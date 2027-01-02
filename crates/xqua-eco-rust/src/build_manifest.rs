//! The build view of one package manifest: targets, features, every
//! dependency edge with its platform, lints, and the `CARGO_PKG_*` values,
//! after workspace inheritance. Also the root-only data a build needs:
//! the resolver, `default-members`, and the `dev`, `release`, `test`, and
//! `bench` profiles.
//!
//! Registry packages carry cargo-normalized manifests and parse with no
//! workspace. Badges and metadata are ignored.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Component, Path, PathBuf},
};

use semver::{Version, VersionReq};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use toml_edit::{DocumentMut, Item, TableLike};
use xqua_os::{DirEntry, Error, Host, Result};

mod serde_version {
    use super::*;

    pub fn serialize<S: Serializer>(
        version: &Version,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&version.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Version, D::Error> {
        let text = String::deserialize(deserializer)?;
        Version::parse(&text).map_err(serde::de::Error::custom)
    }
}

mod serde_req {
    use super::*;

    pub fn serialize<S: Serializer>(
        version: &Option<VersionReq>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match version {
            Some(version) => serializer.serialize_some(&version.to_string()),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Option<VersionReq>, D::Error> {
        let text = Option::<String>::deserialize(deserializer)?;
        match text {
            None => Ok(None),
            Some(text) => VersionReq::parse(&text)
                .map(Some)
                .map_err(serde::de::Error::custom),
        }
    }
}

mod serde_platform {
    use super::*;

    pub fn serialize<S: Serializer>(
        platform: &Option<Platform>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match platform {
            Some(platform) => serializer.serialize_some(&platform.to_string()),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Option<Platform>, D::Error> {
        let text = Option::<String>::deserialize(deserializer)?;
        match text {
            None => Ok(None),
            Some(text) => Platform::parse(&text)
                .map(Some)
                .map_err(serde::de::Error::custom),
        }
    }
}

use crate::{
    cfg::Platform,
    manifest::{Workspace, normalize, read_document, walk_glob},
};

/// One package as the build sees it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BuildManifest {
    /// Package name.
    pub name: String,
    /// Package version (cargo's `0.0.0` when absent).
    #[serde(with = "serde_version")]
    pub version: Version,
    /// Package edition (`2015` when absent).
    pub edition: String,
    /// `package.links`.
    pub links: Option<String>,
    /// `package.rust-version`.
    pub rust_version: Option<String>,
    /// The package directory, absolute and normalized.
    pub dir: PathBuf,
    /// The manifest path, absolute and normalized.
    pub manifest_path: PathBuf,
    /// The build script.
    pub build: BuildScript,
    /// The library target.
    pub lib: Option<LibTarget>,
    /// Binary targets: explicit ones in file order, then discovered ones by name.
    pub bins: Vec<BinTarget>,
    /// Integration test targets: explicit ones in file order, then discovered ones by name.
    pub tests: Vec<TestTarget>,
    /// Example targets: explicit ones in file order, then discovered ones by name.
    #[serde(default)]
    pub examples: Vec<ExampleTarget>,
    /// Benchmark targets: explicit ones in file order, then discovered ones by name.
    #[serde(default)]
    pub benches: Vec<BenchTarget>,
    /// `[features]` plus cargo's implicit optional-dependency features.
    pub features: BTreeMap<String, Vec<FeatureValue>>,
    /// Every dependency edge from every table.
    pub deps: Vec<BuildDep>,
    /// Lints after `[lints] workspace = true` resolution.
    pub lints: Vec<Lint>,
    /// `[lints.rust.unexpected_cfgs] check-cfg` values in file order.
    pub check_cfg: Vec<String>,
    /// Exact `CARGO_PKG_*` values keyed `AUTHORS`, `DESCRIPTION`, `HOMEPAGE`,
    /// `LICENSE`, `LICENSE_FILE`, `README`, `REPOSITORY`, `RUST_VERSION`.
    pub package_fields: BTreeMap<String, String>,
}

/// The package's build script.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BuildScript {
    /// No build script.
    None,
    /// The script path relative to the package directory.
    Path(PathBuf),
}

/// The library target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibTarget {
    /// Crate name (`-` replaced by `_`).
    pub name: String,
    /// Source path relative to the package directory.
    pub path: PathBuf,
    /// `proc-macro = true`.
    pub proc_macro: bool,
    /// Declared `crate-type`, else `["proc-macro"]` or `["lib"]`.
    pub crate_types: Vec<String>,
    /// Target edition (the package edition unless overridden).
    pub edition: String,
    /// Whether unit tests are built for this library (`[lib].test`, default `true`).
    pub test: bool,
    /// Whether doctests are run for this library (`[lib].doctest`, default `true`).
    pub doctest: bool,
    /// Whether the standard test harness is used (`[lib].harness`, default `true`).
    pub harness: bool,
}

/// One binary target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinTarget {
    /// Binary name as declared (may contain `-`).
    pub name: String,
    /// Source path relative to the package directory.
    pub path: PathBuf,
    /// `required-features`.
    pub required_features: Vec<String>,
    /// Target edition.
    pub edition: String,
    /// Whether unit tests are built for this binary (`[[bin]].test`, default `true`).
    pub test: bool,
    /// Whether the standard test harness is used (`[[bin]].harness`, default `true`).
    pub harness: bool,
}

/// One integration test target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestTarget {
    /// Test target name as declared (may contain `-`).
    pub name: String,
    /// Source path relative to the package directory.
    pub path: PathBuf,
    /// `required-features`.
    pub required_features: Vec<String>,
    /// Target edition.
    pub edition: String,
    /// Whether the standard test harness is used (`[[test]].harness`, default `true`).
    pub harness: bool,
    /// Whether it runs without being named by `--test` (`[[test]].test`, default
    /// `true`).
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub test: bool,
}

/// One `[[example]]` target (explicit or auto-discovered under `examples/`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExampleTarget {
    /// Example target name as declared (may contain `-`).
    pub name: String,
    /// Source path relative to the package directory.
    pub path: PathBuf,
    /// `required-features`.
    pub required_features: Vec<String>,
    /// Target edition.
    pub edition: String,
    /// Whether the standard test harness is used (`[[example]].harness`, default `true`).
    pub harness: bool,
    /// Whether it runs under `xqua test` without `--examples` (`[[example]].test`, default `false`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub test: bool,
    /// Declared `crate-type` (defaults to `["bin"]`).
    #[serde(default = "default_bin_crate_types")]
    pub crate_types: Vec<String>,
}

/// One `[[bench]]` target (explicit or auto-discovered under `benches/`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchTarget {
    /// Bench target name as declared (may contain `-`).
    pub name: String,
    /// Source path relative to the package directory.
    pub path: PathBuf,
    /// `required-features`.
    pub required_features: Vec<String>,
    /// Target edition.
    pub edition: String,
    /// Whether the standard test harness is used (`[[bench]].harness`, default `true`).
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub harness: bool,
    /// Whether it runs without being named by `--bench` (`[[bench]].bench`, default `true`).
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub bench: bool,
}

fn default_bin_crate_types() -> Vec<String> {
    vec!["bin".to_string()]
}

fn yes() -> bool {
    true
}

// serde passes a reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_true(value: &bool) -> bool {
    *value
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}

/// One entry of a feature's value list.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FeatureValue {
    /// Another feature of this package.
    Feature(String),
    /// `dep:<name>`: activates an optional dependency, no implicit feature.
    Dep(String),
    /// `<dep>/<feature>` (`weak: false`) or `<dep>?/<feature>` (`weak: true`).
    DepFeature {
        /// The dependency table key.
        dep: String,
        /// The dependency's feature.
        feature: String,
        /// `?/`: only when the dependency is otherwise active.
        weak: bool,
    },
}

/// The table a dependency came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum BuildDepKind {
    /// `[dependencies]`.
    Normal,
    /// `[build-dependencies]`.
    Build,
    /// `[dev-dependencies]`.
    Dev,
}

/// One dependency edge.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BuildDep {
    /// The table key (the extern name before `-` becomes `_`).
    pub name: String,
    /// The actual package name.
    pub package: String,
    /// Declaring table.
    pub kind: BuildDepKind,
    /// `[target.<platform>]` when target specific.
    #[serde(with = "serde_platform")]
    pub platform: Option<Platform>,
    /// `optional = true`.
    pub optional: bool,
    /// `default-features` after workspace inheritance.
    pub default_features: bool,
    /// Requested features after workspace inheritance (additive).
    pub features: Vec<String>,
    /// The version requirement.
    #[serde(with = "serde_req")]
    pub version_req: Option<VersionReq>,
    /// The absolute normalized path of a path dependency.
    pub path: Option<PathBuf>,
}

/// One configured lint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lint {
    /// `missing_docs` for tool `rust`, else `<tool>::<name>`.
    pub name: String,
    /// `allow`, `warn`, `deny`, or `forbid`.
    pub level: String,
    /// Priority, 0 when absent.
    pub priority: i8,
}

/// Root-manifest data a build needs.
#[derive(Clone, Debug, PartialEq)]
pub struct RootInfo {
    /// `workspace.resolver` (or `package.resolver` for a lone package).
    pub resolver: Option<String>,
    /// `workspace.default-members` as absolute normalized directories.
    pub default_members: Option<Vec<PathBuf>>,
    /// Built-in and reachable custom `[profile.*]` tables.
    pub profiles: Profiles,
}

/// Built-in and reachable custom profiles supported by the native engine.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Profiles {
    /// `[profile.dev]`.
    pub dev: ProfileToml,
    /// `[profile.release]`.
    pub release: ProfileToml,
    /// `[profile.test]`.
    pub test: ProfileToml,
    /// `[profile.bench]`.
    pub bench: ProfileToml,
    /// Reachable custom `[profile.<name>]` tables.
    pub custom: BTreeMap<String, ProfileToml>,
}

/// `lto` values the engine supports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Lto {
    /// `false`: no LTO, cargo's default.
    False,
    /// `"off"`: LTO explicitly disabled (`-C lto=off`).
    Off,
    /// `true`: `-C lto`.
    True,
    /// `"fat"`: `-C lto=fat`.
    Fat,
    /// `"thin"`: `-C lto=thin`.
    Thin,
}

/// One profile table as written, values normalized to rustc spellings.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProfileToml {
    /// Inherited profile name (built-in or custom).
    pub inherits: Option<String>,
    /// `"0"` to `"3"`, `"s"`, `"z"`.
    pub opt_level: Option<String>,
    /// `"0"`, `"1"`, `"2"`, `"line-tables-only"`, `"line-directives-only"`.
    pub debug: Option<String>,
    /// `debug-assertions`.
    pub debug_assertions: Option<bool>,
    /// `overflow-checks`.
    pub overflow_checks: Option<bool>,
    /// `codegen-units`.
    pub codegen_units: Option<u32>,
    /// `lto`.
    pub lto: Option<Lto>,
    /// `"none"`, `"debuginfo"`, `"symbols"`.
    pub strip: Option<String>,
    /// `panic`.
    pub panic: Option<String>,
    /// `incremental`.
    pub incremental: Option<bool>,
    /// `build-override`.
    pub build_override: Option<Box<ProfileToml>>,
    /// `package.<name>` and `package."*"`.
    pub package: BTreeMap<String, ProfileToml>,
}

pub(crate) fn parse_error(path: &Path, why: impl std::fmt::Display) -> Error {
    Error::operational("manifest.parse", format!("{}: {why}", path.display()))
}

/// Refuse a name of a package or target that is not one plain file name,
/// because it becomes part of the paths of build output. cargo refuses it too, or
/// cannot build the target. Parsing checks declared names. A name taken from a file
/// is checked when its target is built, so other commands work as with cargo.
pub fn check_name(path: &Path, what: &str, name: &str) -> Result<()> {
    let mut parts = Path::new(name).components();
    let plain = matches!(
        (parts.next(), parts.next()),
        (Some(Component::Normal(part)), None) if part == name
    );
    if plain && !name.contains(['/', '\\']) && !name.trim().is_empty() {
        return Ok(());
    }
    Err(parse_error(
        path,
        format!("{what} name {name:?} must not be empty, a path, `.`, or `..`"),
    ))
}

/// cargo finds no target in an entry whose name starts with a dot.
fn discoverable(entry: &DirEntry) -> bool {
    !entry.name.starts_with('.')
}

fn profile_refused(why: impl std::fmt::Display) -> Error {
    Error::operational(
        "conformance.profile_key",
        format!("{why}; the native engine does not support it, use --via cargo"),
    )
}

pub(crate) fn as_table(item: Option<&Item>) -> Option<&dyn TableLike> {
    item.and_then(Item::as_table_like)
}

pub(crate) fn string_list(item: &Item, path: &Path, what: &str) -> Result<Vec<String>> {
    let array = item
        .as_array()
        .ok_or_else(|| parse_error(path, format!("{what} must be an array of strings")))?;
    array
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| parse_error(path, format!("{what} must be an array of strings")))
        })
        .collect()
}

fn workspace_flag(item: &Item) -> bool {
    item.as_table_like()
        .and_then(|table| table.get("workspace"))
        .and_then(Item::as_bool)
        .unwrap_or(false)
}

/// Lexical relative path from normalized absolute directory `from` to `to`.
/// Returns `None` when `from` and `to` do not share a root/drive prefix.
pub fn relative_to(from: &Path, to: &Path) -> Option<PathBuf> {
    let from_comps: Vec<Component<'_>> = from.components().collect();
    let to_comps: Vec<Component<'_>> = to.components().collect();
    let common = from_comps
        .iter()
        .zip(&to_comps)
        .take_while(|(a, b)| a == b)
        .count();
    if common == 0 {
        return None;
    }
    let has_root_or_prefix = |comps: &[Component<'_>]| {
        comps
            .iter()
            .any(|c| matches!(c, Component::Prefix(_) | Component::RootDir))
    };
    if has_root_or_prefix(&from_comps[common..]) || has_root_or_prefix(&to_comps[common..]) {
        return None;
    }
    if common == from_comps.len() && common == to_comps.len() {
        return Some(PathBuf::from("."));
    }
    let mut out = PathBuf::new();
    for _ in common..from_comps.len() {
        out.push("..");
    }
    for part in &to_comps[common..] {
        out.push(part.as_os_str());
    }
    Some(out)
}

pub(crate) fn path_text(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// What one manifest inherits from its workspace root.
pub(crate) struct Root<'a> {
    pub(crate) dir: &'a Path,
    pub(crate) package: Option<&'a dyn TableLike>,
    pub(crate) dependencies: Option<&'a dyn TableLike>,
    pub(crate) lints: Option<&'a dyn TableLike>,
}

/// A `[package]` value, either its own or inherited through
/// `<key>.workspace = true`; `true` in the pair means inherited.
pub(crate) fn package_item<'a>(
    package: &'a dyn TableLike,
    key: &str,
    root: Option<&Root<'a>>,
    path: &Path,
) -> Result<Option<(&'a Item, bool)>> {
    let Some(item) = package.get(key) else {
        return Ok(None);
    };
    if !workspace_flag(item) {
        return Ok(Some((item, false)));
    }
    let inherited = root
        .and_then(|root| root.package)
        .and_then(|package| package.get(key))
        .ok_or_else(|| {
            parse_error(
                path,
                format!("{key}.workspace = true but workspace.package.{key} is missing"),
            )
        })?;
    Ok(Some((inherited, true)))
}

pub(crate) fn package_string(
    package: &dyn TableLike,
    key: &str,
    root: Option<&Root<'_>>,
    path: &Path,
) -> Result<Option<String>> {
    match package_item(package, key, root, path)? {
        None => Ok(None),
        Some((item, _)) => item
            .as_str()
            .map(|text| Some(text.to_string()))
            .ok_or_else(|| parse_error(path, format!("package.{key} must be a string"))),
    }
}

/// Parse one package manifest. `workspace` supplies inheritance; `None` for a
/// registry package or a lone package (which inherits from its own
/// `[workspace]` table when it has one).
pub fn parse_build_manifest(
    host: &Host<'_>,
    path: &Path,
    workspace: Option<&Workspace>,
) -> Result<BuildManifest> {
    parse_build_manifest_with_root(host, path, workspace.map(|ws| ws.manifest_path.as_path()))
}

pub(crate) struct LoadedDocs {
    pub(crate) manifest_path: PathBuf,
    pub(crate) dir: PathBuf,
    pub(crate) doc: DocumentMut,
    pub(crate) root_dir: PathBuf,
    pub(crate) root_doc: Option<DocumentMut>,
    pub(crate) has_ws_manifest: bool,
}

pub(crate) fn load_manifest_docs(
    host: &Host<'_>,
    path: &Path,
    workspace_root_manifest: Option<&Path>,
) -> Result<LoadedDocs> {
    let manifest_path = normalize(path);
    let dir = manifest_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let doc = read_document(host, &manifest_path)?;
    let ws_manifest = workspace_root_manifest.map(|p| {
        let p = normalize(p);
        if p.file_name() != Some(std::ffi::OsStr::new("Cargo.toml"))
            && host.fs.metadata(&p).is_ok_and(|m| m.is_dir)
        {
            p.join("Cargo.toml")
        } else {
            p
        }
    });
    let root_doc: Option<DocumentMut> = match &ws_manifest {
        Some(ws_mp) if *ws_mp != manifest_path => Some(read_document(host, ws_mp)?),
        _ => None,
    };
    let root_dir: PathBuf = match &ws_manifest {
        Some(ws_mp) => ws_mp
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(".")),
        None => dir.clone(),
    };
    Ok(LoadedDocs {
        manifest_path,
        dir,
        doc,
        root_dir,
        root_doc,
        has_ws_manifest: ws_manifest.is_some(),
    })
}

pub(crate) fn root_from_docs<'a>(docs: &'a LoadedDocs) -> Option<Root<'a>> {
    let root_source: Option<&DocumentMut> = match (&docs.root_doc, docs.has_ws_manifest) {
        (Some(root), _) => Some(root),
        (None, true) => Some(&docs.doc),
        (None, false) => docs.doc.get("workspace").map(|_| &docs.doc),
    };
    let ws_table = root_source.and_then(|root| as_table(root.get("workspace")));
    ws_table.map(|ws| Root {
        dir: &docs.root_dir,
        package: as_table(ws.get("package")),
        dependencies: as_table(ws.get("dependencies")),
        lints: as_table(ws.get("lints")),
    })
}

/// Parse one package manifest with optional workspace-root manifest path for
/// inheritance, avoiding loading unrelated sibling members of external workspaces.
pub fn parse_build_manifest_with_root(
    host: &Host<'_>,
    path: &Path,
    workspace_root_manifest: Option<&Path>,
) -> Result<BuildManifest> {
    let docs = load_manifest_docs(host, path, workspace_root_manifest)?;
    parse_build_manifest_from_docs(host, &docs)
}

pub(crate) fn parse_build_manifest_from_docs(
    host: &Host<'_>,
    docs: &LoadedDocs,
) -> Result<BuildManifest> {
    let manifest_path = docs.manifest_path.clone();
    let dir = docs.dir.clone();
    let doc = &docs.doc;
    let root_dir = &docs.root_dir;
    let root = root_from_docs(docs);
    let root = root.as_ref();

    let package = as_table(doc.get("package"))
        .ok_or_else(|| parse_error(&manifest_path, "no [package] table"))?;
    let name = package
        .get("name")
        .and_then(Item::as_str)
        .ok_or_else(|| parse_error(&manifest_path, "no package name"))?
        .to_string();
    check_name(&manifest_path, "package", &name)?;
    let version = match package_string(package, "version", root, &manifest_path)? {
        Some(text) => Version::parse(&text)
            .map_err(|e| parse_error(&manifest_path, format!("bad package version: {e}")))?,
        None => Version::new(0, 0, 0),
    };
    let edition = package_string(package, "edition", root, &manifest_path)?
        .unwrap_or_else(|| "2015".to_string());
    let links = package
        .get("links")
        .and_then(Item::as_str)
        .map(str::to_string);
    let rust_version = package_string(package, "rust-version", root, &manifest_path)?;

    let mut fields = BTreeMap::new();
    let authors = match package_item(package, "authors", root, &manifest_path)? {
        Some((item, _)) => string_list(item, &manifest_path, "package.authors")?.join(":"),
        None => String::new(),
    };
    fields.insert("AUTHORS".to_string(), authors);
    for (key, env) in [
        ("description", "DESCRIPTION"),
        ("homepage", "HOMEPAGE"),
        ("license", "LICENSE"),
        ("repository", "REPOSITORY"),
    ] {
        let value = package_string(package, key, root, &manifest_path)?.unwrap_or_default();
        fields.insert(env.to_string(), value);
    }
    fields.insert(
        "RUST_VERSION".to_string(),
        rust_version.clone().unwrap_or_default(),
    );
    let license_file = match package_item(package, "license-file", root, &manifest_path)? {
        None => String::new(),
        Some((item, inherited)) => {
            let text = item
                .as_str()
                .ok_or_else(|| parse_error(&manifest_path, "license-file must be a string"))?;
            if inherited {
                let target = normalize(&root_dir.join(text));
                path_text(&relative_to(&dir, &target).unwrap_or(target))
            } else {
                text.to_string()
            }
        }
    };
    fields.insert("LICENSE_FILE".to_string(), license_file);
    let readme = match package_item(package, "readme", root, &manifest_path)? {
        None => infer_readme(host, &dir),
        Some((item, inherited)) => match (item.as_str(), item.as_bool()) {
            (Some(text), _) if inherited => {
                let target = normalize(&root_dir.join(text));
                path_text(&relative_to(&dir, &target).unwrap_or(target))
            }
            (Some(text), _) => text.to_string(),
            (None, Some(false)) => String::new(),
            (None, Some(true)) => {
                if inherited {
                    let found = infer_readme(host, root_dir);
                    if found.is_empty() {
                        found
                    } else {
                        let target = root_dir.join(found);
                        path_text(&relative_to(&dir, &target).unwrap_or(target))
                    }
                } else {
                    infer_readme(host, &dir)
                }
            }
            _ => {
                return Err(parse_error(
                    &manifest_path,
                    "readme must be a string or bool",
                ));
            }
        },
    };
    fields.insert("README".to_string(), readme);

    let deps = parse_deps(doc, &dir, root, &manifest_path)?;
    let mut features = parse_features(doc, &manifest_path)?;
    add_implicit_features(&mut features, &deps);
    let (lints, check_cfg) = parse_lints(doc, root, &manifest_path)?;
    let build = parse_build_script(host, package, &dir, &manifest_path)?;
    let lib = parse_lib(host, doc, package, &name, &edition, &dir, &manifest_path)?;
    let bins = parse_bins(host, doc, package, &name, &edition, &dir, &manifest_path)?;
    let tests = parse_tests(host, doc, package, &edition, &dir, &manifest_path)?;
    let examples = parse_examples(host, doc, package, &edition, &dir, &manifest_path)?;
    let benches = parse_benches(host, doc, package, &edition, &dir, &manifest_path)?;

    Ok(BuildManifest {
        name,
        version,
        edition,
        links,
        rust_version,
        dir,
        manifest_path,
        build,
        lib,
        bins,
        tests,
        examples,
        benches,
        features,
        deps,
        lints,
        check_cfg,
        package_fields: fields,
    })
}

pub(crate) fn exists_file(host: &Host<'_>, path: &Path) -> bool {
    host.fs.metadata(path).is_ok_and(|meta| !meta.is_dir)
}

pub(crate) fn exists_dir(host: &Host<'_>, path: &Path) -> bool {
    host.fs.metadata(path).is_ok_and(|meta| meta.is_dir)
}

/// Cargo's default readme: the first of `README.md`, `README.txt`, `README`
/// present in `dir`, else empty.
fn infer_readme(host: &Host<'_>, dir: &Path) -> String {
    ["README.md", "README.txt", "README"]
        .into_iter()
        .find(|name| exists_file(host, &dir.join(name)))
        .map(str::to_string)
        .unwrap_or_default()
}

fn parse_build_script(
    host: &Host<'_>,
    package: &dyn TableLike,
    dir: &Path,
    path: &Path,
) -> Result<BuildScript> {
    match package.get("build") {
        None => Ok(if exists_file(host, &dir.join("build.rs")) {
            BuildScript::Path(PathBuf::from("build.rs"))
        } else {
            BuildScript::None
        }),
        Some(item) => match (item.as_str(), item.as_bool()) {
            (Some(text), _) => Ok(BuildScript::Path(PathBuf::from(text))),
            (None, Some(false)) => Ok(BuildScript::None),
            (None, Some(true)) => Ok(BuildScript::Path(PathBuf::from("build.rs"))),
            _ => Err(parse_error(path, "package.build must be a string or bool")),
        },
    }
}

fn bool_key(table: &dyn TableLike, keys: &[&str]) -> Option<bool> {
    keys.iter()
        .find_map(|key| table.get(key))
        .and_then(Item::as_bool)
}

pub(crate) fn bool_or_true(
    table: Option<&dyn TableLike>,
    key: &str,
    path: &Path,
    what: &str,
) -> Result<bool> {
    match table.and_then(|t| t.get(key)) {
        None => Ok(true),
        Some(item) => item
            .as_bool()
            .ok_or_else(|| parse_error(path, format!("{what} must be a bool"))),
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

pub(crate) fn array_of_tables<'a>(
    doc: &'a DocumentMut,
    key: &str,
    path: &Path,
) -> Result<Vec<&'a dyn TableLike>> {
    let mut entries: Vec<&dyn TableLike> = Vec::new();
    match doc.get(key) {
        None => {}
        Some(Item::ArrayOfTables(array)) => {
            for table in array.iter() {
                entries.push(table);
            }
        }
        Some(item) => {
            let array = item.as_array().ok_or_else(|| {
                parse_error(path, format!("[[{key}]] must be an array of tables"))
            })?;
            for value in array.iter() {
                let table = value.as_inline_table().ok_or_else(|| {
                    parse_error(path, format!("[[{key}]] entries must be tables"))
                })?;
                entries.push(table);
            }
        }
    }
    Ok(entries)
}

fn parse_lib(
    host: &Host<'_>,
    doc: &DocumentMut,
    package: &dyn TableLike,
    name: &str,
    edition: &str,
    dir: &Path,
    path: &Path,
) -> Result<Option<LibTarget>> {
    let table = as_table(doc.get("lib"));
    let autolib = package
        .get("autolib")
        .and_then(Item::as_bool)
        .unwrap_or(true);
    let default_path = PathBuf::from("src/lib.rs");
    let explicit_path = table
        .and_then(|lib| lib.get("path"))
        .and_then(Item::as_str)
        .map(PathBuf::from);
    if table.is_none() && !(autolib && exists_file(host, &dir.join(&default_path))) {
        return Ok(None);
    }
    let lib_path = match explicit_path {
        Some(explicit) => explicit,
        None if exists_file(host, &dir.join(&default_path)) => default_path,
        None => {
            return Err(parse_error(
                path,
                "[lib] has no path and src/lib.rs is missing",
            ));
        }
    };
    let lib_name = table
        .and_then(|lib| lib.get("name"))
        .and_then(Item::as_str)
        .unwrap_or(name)
        .replace('-', "_");
    check_name(path, "lib", &lib_name)?;
    let proc_macro = table
        .and_then(|lib| bool_key(lib, &["proc-macro", "proc_macro"]))
        .unwrap_or(false);
    let declared =
        match table.and_then(|lib| lib.get("crate-type").or_else(|| lib.get("crate_type"))) {
            Some(item) => string_list(item, path, "lib.crate-type")?,
            None => Vec::new(),
        };
    let crate_types = if !declared.is_empty() {
        declared
    } else if proc_macro {
        vec!["proc-macro".to_string()]
    } else {
        vec!["lib".to_string()]
    };
    let lib_edition = table
        .and_then(|lib| lib.get("edition"))
        .and_then(Item::as_str)
        .unwrap_or(edition)
        .to_string();
    let test = bool_or_true(table, "test", path, "lib.test")?;
    let doctest = bool_or_true(table, "doctest", path, "lib.doctest")?;
    let harness = bool_or_true(table, "harness", path, "lib.harness")?;
    Ok(Some(LibTarget {
        name: lib_name,
        path: lib_path,
        proc_macro,
        crate_types,
        edition: lib_edition,
        test,
        doctest,
        harness,
    }))
}

fn parse_bins(
    host: &Host<'_>,
    doc: &DocumentMut,
    package: &dyn TableLike,
    name: &str,
    edition: &str,
    dir: &Path,
    path: &Path,
) -> Result<Vec<BinTarget>> {
    let mut explicit = Vec::new();
    let mut seen_names = BTreeSet::new();
    for table in array_of_tables(doc, "bin", path)? {
        let bin_name = table
            .get("name")
            .and_then(Item::as_str)
            .ok_or_else(|| parse_error(path, "a [[bin]] entry has no name"))?
            .to_string();
        check_name(path, "bin", &bin_name)?;
        if bin_name == "deps" {
            return Err(parse_error(
                path,
                "bin target name `deps` is reserved because it collides with the deps directory",
            ));
        }
        if !seen_names.insert(bin_name.clone()) {
            return Err(parse_error(
                path,
                format!("duplicate [[bin]] target name `{bin_name}`"),
            ));
        }
        let bin_path = match table.get("path").and_then(Item::as_str) {
            Some(text) => PathBuf::from(text),
            None => {
                let candidates = [
                    PathBuf::from(format!("src/bin/{bin_name}.rs")),
                    PathBuf::from(format!("src/bin/{bin_name}/main.rs")),
                ];
                match candidates
                    .into_iter()
                    .find(|candidate| exists_file(host, &dir.join(candidate)))
                {
                    Some(found) => found,
                    None if bin_name == name && exists_file(host, &dir.join("src/main.rs")) => {
                        PathBuf::from("src/main.rs")
                    }
                    None => {
                        return Err(parse_error(
                            path,
                            format!("cannot find the source of bin {bin_name}"),
                        ));
                    }
                }
            }
        };
        let required_features = match table.get("required-features") {
            Some(item) => string_list(item, path, "bin.required-features")?,
            None => Vec::new(),
        };
        let bin_edition = table
            .get("edition")
            .and_then(Item::as_str)
            .unwrap_or(edition)
            .to_string();
        let test = bool_or_true(Some(table), "test", path, "bin.test")?;
        let harness = bool_or_true(Some(table), "harness", path, "bin.harness")?;
        explicit.push(BinTarget {
            name: bin_name,
            path: bin_path,
            required_features,
            edition: bin_edition,
            test,
            harness,
        });
    }
    // Edition 2015 turns discovery off as soon as any bin is declared.
    let autobins = package
        .get("autobins")
        .and_then(Item::as_bool)
        .unwrap_or(!(edition == "2015" && !explicit.is_empty()));
    if !autobins {
        return Ok(explicit);
    }
    let mut discovered: BTreeMap<String, PathBuf> = BTreeMap::new();
    if exists_file(host, &dir.join("src/main.rs")) {
        discovered.insert(name.to_string(), PathBuf::from("src/main.rs"));
    }
    let bin_dir = dir.join("src/bin");
    if exists_dir(host, &bin_dir)
        && let Ok(entries) = host.fs.read_dir(&bin_dir)
    {
        for entry in entries.into_iter().filter(discoverable) {
            if entry.is_dir {
                let main = PathBuf::from(format!("src/bin/{}/main.rs", entry.name));
                if exists_file(host, &dir.join(&main)) {
                    discovered.entry(entry.name.clone()).or_insert(main);
                }
            } else if let Some(stem) = entry.name.strip_suffix(".rs") {
                discovered
                    .entry(stem.to_string())
                    .or_insert_with(|| PathBuf::from(format!("src/bin/{}", entry.name)));
            }
        }
    }
    let names: BTreeSet<String> = explicit.iter().map(|bin| bin.name.clone()).collect();
    let paths: BTreeSet<PathBuf> = explicit.iter().map(|bin| bin.path.clone()).collect();
    for (bin_name, bin_path) in discovered {
        if names.contains(&bin_name) || paths.contains(&bin_path) {
            continue;
        }
        if bin_name == "deps" {
            return Err(parse_error(
                path,
                "bin target name `deps` is reserved because it collides with the deps directory",
            ));
        }
        explicit.push(BinTarget {
            name: bin_name,
            path: bin_path,
            required_features: Vec::new(),
            edition: edition.to_string(),
            test: true,
            harness: true,
        });
    }
    Ok(explicit)
}

fn parse_tests(
    host: &Host<'_>,
    doc: &DocumentMut,
    package: &dyn TableLike,
    edition: &str,
    dir: &Path,
    path: &Path,
) -> Result<Vec<TestTarget>> {
    let mut explicit = Vec::new();
    let mut seen_names = BTreeSet::new();
    for table in array_of_tables(doc, "test", path)? {
        let test_name = table
            .get("name")
            .and_then(Item::as_str)
            .ok_or_else(|| parse_error(path, "a [[test]] entry has no name"))?
            .to_string();
        check_name(path, "test", &test_name)?;
        if !seen_names.insert(test_name.clone()) {
            return Err(parse_error(
                path,
                format!("duplicate [[test]] target name `{test_name}`"),
            ));
        }
        let test_path = match table.get("path").and_then(Item::as_str) {
            Some(text) => PathBuf::from(text),
            None => {
                let candidates = [
                    PathBuf::from(format!("tests/{test_name}.rs")),
                    PathBuf::from(format!("tests/{test_name}/main.rs")),
                ];
                candidates
                    .into_iter()
                    .find(|candidate| exists_file(host, &dir.join(candidate)))
                    .ok_or_else(|| {
                        parse_error(path, format!("cannot find the source of test {test_name}"))
                    })?
            }
        };
        let required_features = match table.get("required-features") {
            Some(item) => string_list(item, path, "test.required-features")?,
            None => Vec::new(),
        };
        let test_edition = table
            .get("edition")
            .and_then(Item::as_str)
            .unwrap_or(edition)
            .to_string();
        let harness = bool_or_true(Some(table), "harness", path, "test.harness")?;
        let test = bool_or_true(Some(table), "test", path, "test.test")?;
        explicit.push(TestTarget {
            name: test_name,
            path: test_path,
            required_features,
            edition: test_edition,
            harness,
            test,
        });
    }
    // Edition 2015 turns discovery off as soon as any test is declared.
    let autotests = package
        .get("autotests")
        .and_then(Item::as_bool)
        .unwrap_or(!(edition == "2015" && !explicit.is_empty()));
    if !autotests {
        return Ok(explicit);
    }
    let mut discovered: BTreeMap<String, PathBuf> = BTreeMap::new();
    let test_dir = dir.join("tests");
    if exists_dir(host, &test_dir)
        && let Ok(entries) = host.fs.read_dir(&test_dir)
    {
        for entry in entries.into_iter().filter(discoverable) {
            if entry.is_dir {
                let main = PathBuf::from(format!("tests/{}/main.rs", entry.name));
                if exists_file(host, &dir.join(&main)) {
                    discovered.entry(entry.name.clone()).or_insert(main);
                }
            } else if let Some(stem) = entry.name.strip_suffix(".rs") {
                let rel = PathBuf::from(format!("tests/{}", entry.name));
                if exists_file(host, &dir.join(&rel)) {
                    discovered.insert(stem.to_string(), rel);
                }
            }
        }
    }
    let names: BTreeSet<String> = explicit.iter().map(|t| t.name.clone()).collect();
    let paths: BTreeSet<PathBuf> = explicit.iter().map(|t| t.path.clone()).collect();
    for (test_name, test_path) in discovered {
        if names.contains(&test_name) || paths.contains(&test_path) {
            continue;
        }
        explicit.push(TestTarget {
            name: test_name,
            path: test_path,
            required_features: Vec::new(),
            edition: edition.to_string(),
            harness: true,
            test: true,
        });
    }
    Ok(explicit)
}

/// Explicit `[[example]]` entries and auto-discovered `examples/*.rs` /
/// `examples/*/main.rs` targets.
fn parse_examples(
    host: &Host<'_>,
    doc: &DocumentMut,
    package: &dyn TableLike,
    edition: &str,
    dir: &Path,
    path: &Path,
) -> Result<Vec<ExampleTarget>> {
    let mut explicit = Vec::new();
    let mut seen_names = BTreeSet::new();
    for table in array_of_tables(doc, "example", path)? {
        let name = table
            .get("name")
            .and_then(Item::as_str)
            .ok_or_else(|| parse_error(path, "an [[example]] entry has no name"))?
            .to_string();
        check_name(path, "example", &name)?;
        if !seen_names.insert(name.clone()) {
            return Err(parse_error(
                path,
                format!("duplicate [[example]] target name `{name}`"),
            ));
        }
        let source = match table.get("path").and_then(Item::as_str) {
            Some(text) => PathBuf::from(text),
            // A published crate may leave the source out: that fails only
            // when the example is built.
            None => Some(PathBuf::from(format!("examples/{name}/main.rs")))
                .filter(|main| exists_file(host, &dir.join(main)))
                .unwrap_or_else(|| PathBuf::from(format!("examples/{name}.rs"))),
        };
        let declared = match table.get("crate-type").or_else(|| table.get("crate_type")) {
            Some(item) => string_list(item, path, "example.crate-type")?,
            None => Vec::new(),
        };
        let crate_types = if declared.is_empty() {
            default_bin_crate_types()
        } else {
            declared
        };
        explicit.push(ExampleTarget {
            name,
            path: source,
            required_features: match table.get("required-features") {
                Some(item) => string_list(item, path, "example.required-features")?,
                None => Vec::new(),
            },
            edition: table
                .get("edition")
                .and_then(Item::as_str)
                .unwrap_or(edition)
                .to_string(),
            harness: bool_or_true(Some(table), "harness", path, "example.harness")?,
            test: bool_or_false(Some(table), "test", path, "example.test")?,
            crate_types,
        });
    }
    let autoexamples = package
        .get("autoexamples")
        .and_then(Item::as_bool)
        .unwrap_or(!(edition == "2015" && !explicit.is_empty()));
    if !autoexamples {
        return Ok(explicit);
    }
    let mut discovered: BTreeMap<String, PathBuf> = BTreeMap::new();
    let examples_dir = dir.join("examples");
    if exists_dir(host, &examples_dir)
        && let Ok(entries) = host.fs.read_dir(&examples_dir)
    {
        for entry in entries.into_iter().filter(discoverable) {
            if entry.is_dir {
                let main = PathBuf::from(format!("examples/{}/main.rs", entry.name));
                if exists_file(host, &dir.join(&main)) {
                    discovered.insert(entry.name, main);
                }
            } else if let Some(stem) = entry.name.strip_suffix(".rs") {
                let rel = PathBuf::from(format!("examples/{}", entry.name));
                if exists_file(host, &dir.join(&rel)) {
                    discovered.insert(stem.to_string(), rel);
                }
            }
        }
    }
    let names: BTreeSet<String> = explicit.iter().map(|t| t.name.clone()).collect();
    let paths: BTreeSet<PathBuf> = explicit.iter().map(|t| t.path.clone()).collect();
    for (example_name, example_path) in discovered {
        if names.contains(&example_name) || paths.contains(&example_path) {
            continue;
        }
        explicit.push(ExampleTarget {
            name: example_name,
            path: example_path,
            required_features: Vec::new(),
            edition: edition.to_string(),
            harness: true,
            test: false,
            crate_types: default_bin_crate_types(),
        });
    }
    Ok(explicit)
}

/// Explicit `[[bench]]` entries and auto-discovered `benches/*.rs` /
/// `benches/*/main.rs` targets.
fn parse_benches(
    host: &Host<'_>,
    doc: &DocumentMut,
    package: &dyn TableLike,
    edition: &str,
    dir: &Path,
    path: &Path,
) -> Result<Vec<BenchTarget>> {
    let mut explicit = Vec::new();
    let mut seen_names = BTreeSet::new();
    for table in array_of_tables(doc, "bench", path)? {
        let name = table
            .get("name")
            .and_then(Item::as_str)
            .ok_or_else(|| parse_error(path, "a [[bench]] entry has no name"))?
            .to_string();
        check_name(path, "bench", &name)?;
        if !seen_names.insert(name.clone()) {
            return Err(parse_error(
                path,
                format!("duplicate [[bench]] target name `{name}`"),
            ));
        }
        let source = match table.get("path").and_then(Item::as_str) {
            Some(text) => PathBuf::from(text),
            // A published crate may leave the source out: that fails only when the bench is built.
            None => {
                let file = PathBuf::from(format!("benches/{name}.rs"));
                let main = PathBuf::from(format!("benches/{name}/main.rs"));
                if exists_file(host, &dir.join(&file)) {
                    file
                } else if exists_file(host, &dir.join(&main)) {
                    main
                } else {
                    file
                }
            }
        };
        explicit.push(BenchTarget {
            name,
            path: source,
            required_features: match table.get("required-features") {
                Some(item) => string_list(item, path, "bench.required-features")?,
                None => Vec::new(),
            },
            edition: table
                .get("edition")
                .and_then(Item::as_str)
                .unwrap_or(edition)
                .to_string(),
            harness: bool_or_true(Some(table), "harness", path, "bench.harness")?,
            bench: bool_or_true(Some(table), "bench", path, "bench.bench")?,
        });
    }
    let autobenches = package
        .get("autobenches")
        .and_then(Item::as_bool)
        .unwrap_or(!(edition == "2015" && !explicit.is_empty()));
    if !autobenches {
        return Ok(explicit);
    }
    let mut discovered: BTreeMap<String, PathBuf> = BTreeMap::new();
    let benches_dir = dir.join("benches");
    if exists_dir(host, &benches_dir)
        && let Ok(entries) = host.fs.read_dir(&benches_dir)
    {
        for entry in entries.into_iter().filter(discoverable) {
            if entry.is_dir {
                let main = PathBuf::from(format!("benches/{}/main.rs", entry.name));
                if exists_file(host, &dir.join(&main)) {
                    discovered.entry(entry.name.clone()).or_insert(main);
                }
            } else if let Some(stem) = entry.name.strip_suffix(".rs") {
                let rel = PathBuf::from(format!("benches/{}", entry.name));
                if exists_file(host, &dir.join(&rel)) {
                    discovered.insert(stem.to_string(), rel);
                }
            }
        }
    }
    let names: BTreeSet<String> = explicit.iter().map(|t| t.name.clone()).collect();
    let paths: BTreeSet<PathBuf> = explicit.iter().map(|t| t.path.clone()).collect();
    for (bench_name, bench_path) in discovered {
        if names.contains(&bench_name) || paths.contains(&bench_path) {
            continue;
        }
        explicit.push(BenchTarget {
            name: bench_name,
            path: bench_path,
            required_features: Vec::new(),
            edition: edition.to_string(),
            harness: true,
            bench: true,
        });
    }
    Ok(explicit)
}

fn parse_features(doc: &DocumentMut, path: &Path) -> Result<BTreeMap<String, Vec<FeatureValue>>> {
    let mut out = BTreeMap::new();
    let Some(table) = as_table(doc.get("features")) else {
        return Ok(out);
    };
    for (feature, item) in table.iter() {
        let values = string_list(item, path, &format!("features.{feature}"))?
            .into_iter()
            .map(|text| parse_feature_value(&text))
            .collect();
        out.insert(feature.to_string(), values);
    }
    Ok(out)
}

/// Parse one `[features]` entry value (`dep:<name>`, `<dep>/<feat>`, `<dep>?/<feat>`, or `<feat>`).
pub fn parse_feature_value(text: &str) -> FeatureValue {
    if let Some(dep) = text.strip_prefix("dep:") {
        return FeatureValue::Dep(dep.to_string());
    }
    if let Some((dep, feature)) = text.split_once('/') {
        let (dep, weak) = match dep.strip_suffix('?') {
            Some(dep) => (dep, true),
            None => (dep, false),
        };
        return FeatureValue::DepFeature {
            dep: dep.to_string(),
            feature: feature.to_string(),
            weak,
        };
    }
    FeatureValue::Feature(text.to_string())
}

/// An optional dependency never named as `dep:<name>` in `[features]` gets
/// an implicit feature `<name> = ["dep:<name>"]` across all Rust editions.
fn add_implicit_features(features: &mut BTreeMap<String, Vec<FeatureValue>>, deps: &[BuildDep]) {
    let named: BTreeSet<String> = features
        .values()
        .flatten()
        .filter_map(|value| match value {
            FeatureValue::Dep(dep) => Some(dep.clone()),
            _ => None,
        })
        .collect();
    for dep in deps
        .iter()
        .filter(|dep| dep.optional && dep.kind != BuildDepKind::Dev)
    {
        if named.contains(&dep.name) || features.contains_key(&dep.name) {
            continue;
        }
        features.insert(dep.name.clone(), vec![FeatureValue::Dep(dep.name.clone())]);
    }
}

const DEP_TABLES: [(&str, BuildDepKind); 5] = [
    ("dependencies", BuildDepKind::Normal),
    ("build-dependencies", BuildDepKind::Build),
    ("build_dependencies", BuildDepKind::Build),
    ("dev-dependencies", BuildDepKind::Dev),
    ("dev_dependencies", BuildDepKind::Dev),
];

fn parse_deps(
    doc: &DocumentMut,
    dir: &Path,
    root: Option<&Root<'_>>,
    path: &Path,
) -> Result<Vec<BuildDep>> {
    let mut out = Vec::new();
    for (table_name, kind) in DEP_TABLES {
        if let Some(table) = as_table(doc.get(table_name)) {
            for (key, item) in table.iter() {
                out.push(parse_dep(key, item, kind, None, dir, root, path)?);
            }
        }
    }
    if let Some(targets) = as_table(doc.get("target")) {
        for (platform_key, item) in targets.iter() {
            let Some(target) = item.as_table_like() else {
                continue;
            };
            let platform = Platform::parse(platform_key)?;
            for (table_name, kind) in DEP_TABLES {
                if let Some(table) = as_table(target.get(table_name)) {
                    for (key, item) in table.iter() {
                        out.push(parse_dep(
                            key,
                            item,
                            kind,
                            Some(platform.clone()),
                            dir,
                            root,
                            path,
                        )?);
                    }
                }
            }
        }
    }
    Ok(out)
}

fn parse_version_req(key: &str, text: Option<&str>) -> Result<Option<VersionReq>> {
    text.map(|version| {
        VersionReq::parse(version).map_err(|e| {
            Error::operational(
                "manifest.version_req",
                format!("{key}: invalid version requirement {version:?}: {e}"),
            )
        })
    })
    .transpose()
}

fn parse_dep(
    key: &str,
    item: &Item,
    kind: BuildDepKind,
    platform: Option<Platform>,
    dir: &Path,
    root: Option<&Root<'_>>,
    path: &Path,
) -> Result<BuildDep> {
    if let Some(version) = item.as_str() {
        return Ok(BuildDep {
            name: key.to_string(),
            package: key.to_string(),
            kind,
            platform,
            optional: false,
            default_features: true,
            features: Vec::new(),
            version_req: parse_version_req(key, Some(version))?,
            path: None,
        });
    }
    let table = item.as_table_like().ok_or_else(|| {
        parse_error(
            path,
            format!("dependency {key} is neither a version string nor a table"),
        )
    })?;
    let optional = table
        .get("optional")
        .and_then(Item::as_bool)
        .unwrap_or(false);
    let own_features = match table.get("features") {
        Some(item) => string_list(item, path, &format!("{key}.features"))?,
        None => Vec::new(),
    };
    let own_default = bool_key(table, &["default-features", "default_features"]);
    if workspace_flag(item) {
        let root = root.ok_or_else(|| {
            parse_error(path, format!("{key}.workspace = true outside a workspace"))
        })?;
        let inherited = root
            .dependencies
            .and_then(|deps| deps.get(key))
            .ok_or_else(|| {
                parse_error(
                    path,
                    format!("{key}.workspace = true but workspace.dependencies.{key} is missing"),
                )
            })?;
        let (package, version, dep_path, ws_default, mut features) = match inherited.as_str() {
            Some(version) => (key.to_string(), Some(version), None, None, Vec::new()),
            None => {
                let ws = inherited.as_table_like().ok_or_else(|| {
                    parse_error(path, format!("workspace.dependencies.{key} is not a table"))
                })?;
                let features = match ws.get("features") {
                    Some(item) => string_list(item, path, &format!("{key}.features"))?,
                    None => Vec::new(),
                };
                (
                    ws.get("package")
                        .and_then(Item::as_str)
                        .unwrap_or(key)
                        .to_string(),
                    ws.get("version").and_then(Item::as_str),
                    ws.get("path").and_then(Item::as_str),
                    bool_key(ws, &["default-features", "default_features"]),
                    features,
                )
            }
        };
        for feature in own_features {
            if !features.contains(&feature) {
                features.push(feature);
            }
        }
        // Cargo: a member may turn default features on over a workspace
        // `false`, never off over a workspace `true` (a warning, ignored).
        let default_features = own_default == Some(true) || ws_default.unwrap_or(true);
        return Ok(BuildDep {
            name: key.to_string(),
            package,
            kind,
            platform,
            optional,
            default_features,
            features,
            version_req: parse_version_req(key, version)?,
            path: dep_path.map(|text| normalize(&root.dir.join(text))),
        });
    }
    Ok(BuildDep {
        name: key.to_string(),
        package: table
            .get("package")
            .and_then(Item::as_str)
            .unwrap_or(key)
            .to_string(),
        kind,
        platform,
        optional,
        default_features: own_default.unwrap_or(true),
        features: own_features,
        version_req: parse_version_req(key, table.get("version").and_then(Item::as_str))?,
        path: table
            .get("path")
            .and_then(Item::as_str)
            .map(|text| normalize(&dir.join(text))),
    })
}

fn parse_lints(
    doc: &DocumentMut,
    root: Option<&Root<'_>>,
    path: &Path,
) -> Result<(Vec<Lint>, Vec<String>)> {
    let Some(own) = as_table(doc.get("lints")) else {
        return Ok((Vec::new(), Vec::new()));
    };
    let table: &dyn TableLike = if own.get("workspace").and_then(Item::as_bool) == Some(true) {
        if own.len() > 1 {
            return Err(parse_error(
                path,
                "[lints] workspace = true cannot be combined with other lints",
            ));
        }
        root.and_then(|root| root.lints).ok_or_else(|| {
            parse_error(
                path,
                "[lints] workspace = true but [workspace.lints] is missing",
            )
        })?
    } else {
        own
    };
    let mut lints = Vec::new();
    let mut check_cfg = Vec::new();
    for (tool, item) in table.iter() {
        let tool_table = item
            .as_table_like()
            .ok_or_else(|| parse_error(path, format!("lints.{tool} must be a table")))?;
        for (lint, value) in tool_table.iter() {
            let (level, priority) = match value.as_str() {
                Some(level) => (level.to_string(), 0i64),
                None => {
                    let config = value.as_table_like().ok_or_else(|| {
                        parse_error(
                            path,
                            format!("lints.{tool}.{lint} must be a level or table"),
                        )
                    })?;
                    if tool == "rust"
                        && lint == "unexpected_cfgs"
                        && let Some(values) = config.get("check-cfg")
                    {
                        check_cfg.extend(string_list(values, path, "check-cfg")?);
                    }
                    let level = config.get("level").and_then(Item::as_str).ok_or_else(|| {
                        parse_error(path, format!("lints.{tool}.{lint} has no level"))
                    })?;
                    let priority = config
                        .get("priority")
                        .map(|item| {
                            item.as_integer().ok_or_else(|| {
                                parse_error(path, format!("lints.{tool}.{lint}.priority"))
                            })
                        })
                        .transpose()?
                        .unwrap_or(0);
                    (level.to_string(), priority)
                }
            };
            if !matches!(level.as_str(), "allow" | "warn" | "deny" | "forbid") {
                return Err(parse_error(
                    path,
                    format!("lints.{tool}.{lint}: unknown level {level:?}"),
                ));
            }
            let priority = i8::try_from(priority).map_err(|_| {
                parse_error(path, format!("lints.{tool}.{lint}: priority out of range"))
            })?;
            let name = if tool == "rust" {
                lint.to_string()
            } else {
                format!("{tool}::{lint}")
            };
            lints.push(Lint {
                name,
                level,
                priority,
            });
        }
    }
    Ok((lints, check_cfg))
}

const MAX_PROFILE_DEPTH: usize = 16;

const RESERVED_PROFILE_NAMES: [&str; 9] = [
    "debug",
    "doc",
    "build",
    "check",
    "rustc",
    "rustdoc",
    "deps",
    "examples",
    "incremental",
];

/// Validate a profile name for CLI `--profile` and `[profile.<name>]`.
///
/// Accepts non-empty ASCII `[A-Za-z0-9_-]+` names not starting with `-` and
/// outside Cargo's reserved profile names.
pub fn validate_profile_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(profile_refused("profile name cannot be empty"));
    }
    if name.starts_with('-') {
        return Err(profile_refused(format!(
            "profile name {name:?} cannot start with '-'"
        )));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(profile_refused(format!(
            "profile name {name:?} must contain only ASCII letters, digits, '_', or '-'"
        )));
    }
    if RESERVED_PROFILE_NAMES.contains(&name) {
        return Err(profile_refused(format!(
            "profile name {name:?} is reserved"
        )));
    }
    Ok(())
}

/// `workspace.default-members` with its patterns expanded, as absolute
/// normalized directories.
pub(crate) fn default_member_dirs(
    host: &Host<'_>,
    workspace: Option<&dyn TableLike>,
    root_manifest: &Path,
) -> Result<Option<Vec<PathBuf>>> {
    let Some(item) = workspace.and_then(|ws| ws.get("default-members")) else {
        return Ok(None);
    };
    let dir = root_manifest.parent().unwrap_or(Path::new("."));
    let patterns = string_list(item, root_manifest, "workspace.default-members")?;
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
            let components: Vec<&str> = pattern.split('/').filter(|c| !c.is_empty()).collect();
            let mut matches = Vec::new();
            walk_glob(host, dir, &components, &mut matches)?;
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
    Ok(Some(dirs))
}

/// Parse the root manifest's resolver, `default-members`, and all built-in
/// profiles, refusing unknown `[profile.*]` tables.
pub fn parse_root(host: &Host<'_>, root_manifest: &Path) -> Result<RootInfo> {
    parse_root_for_profile(host, root_manifest, None)
}

/// Parse the root manifest's resolver, `default-members`, and profiles.
///
/// When `active` is `None`, every `[profile.*]` table is validated and unknown
/// custom profiles are refused. When `active` is `Some(name)`, every
/// `[profile.*]` entry must still be a TOML table, and only the profiles
/// reachable along `name`'s `inherits` chain are validated (built-ins and any
/// reachable custom profiles, up to depth 16 with cycle detection, terminating
/// in `dev` or `release`). Unreachable custom profiles are ignored.
pub fn parse_root_for_profile(
    host: &Host<'_>,
    root_manifest: &Path,
    active: Option<&str>,
) -> Result<RootInfo> {
    let root_manifest = normalize(root_manifest);
    let doc = read_document(host, &root_manifest)?;
    let workspace = as_table(doc.get("workspace"));
    let resolver = workspace
        .and_then(|ws| ws.get("resolver"))
        .or_else(|| as_table(doc.get("package")).and_then(|package| package.get("resolver")))
        .and_then(Item::as_str)
        .map(str::to_string);
    let default_members = default_member_dirs(host, workspace, &root_manifest)?;
    let mut profiles = Profiles::default();
    let profile_table = as_table(doc.get("profile"));
    if let Some(table) = profile_table {
        for (name, item) in table.iter() {
            if item.as_table_like().is_none() {
                return Err(parse_error(&root_manifest, format!("profile.{name}")));
            }
        }
    }
    match active {
        None => {
            if let Some(table) = profile_table {
                for (name, item) in table.iter() {
                    let profile = item.as_table_like().expect("validated table");
                    match name {
                        "dev" => {
                            profiles.dev =
                                parse_profile(profile, &format!("profile.{name}"), Level::Top)?
                        }
                        "release" => {
                            profiles.release =
                                parse_profile(profile, &format!("profile.{name}"), Level::Top)?
                        }
                        "test" => {
                            profiles.test =
                                parse_profile(profile, &format!("profile.{name}"), Level::Top)?
                        }
                        "bench" => {
                            profiles.bench =
                                parse_profile(profile, &format!("profile.{name}"), Level::Top)?
                        }
                        _ => {
                            return Err(profile_refused(format!(
                                "custom profile [profile.{name}] in {}",
                                root_manifest.display()
                            )));
                        }
                    }
                }
            }
            validate_profile_inheritance(&profiles)?;
        }
        Some(active_name) => {
            validate_profile_name(active_name)?;
            let mut cur = active_name.to_string();
            let mut visited = BTreeSet::new();
            loop {
                if !visited.insert(cur.clone()) {
                    return Err(profile_refused(format!(
                        "profile inheritance cycle involving `{cur}`"
                    )));
                }
                if visited.len() > MAX_PROFILE_DEPTH {
                    return Err(profile_refused(format!(
                        "profile inheritance depth exceeds {MAX_PROFILE_DEPTH} starting from `{active_name}`"
                    )));
                }
                if let Some(builtin) = canonical_builtin_profile(&cur) {
                    if let Some(table) = profile_table
                        && let Some(item) = table.get(builtin)
                    {
                        let profile = item.as_table_like().expect("validated table");
                        let parsed =
                            parse_profile(profile, &format!("profile.{builtin}"), Level::Top)?;
                        match builtin {
                            "dev" => profiles.dev = parsed,
                            "release" => profiles.release = parsed,
                            "test" => profiles.test = parsed,
                            "bench" => profiles.bench = parsed,
                            _ => unreachable!(),
                        }
                    }
                    let inherits = match builtin {
                        "dev" => profiles.dev.inherits.as_deref(),
                        "release" => profiles.release.inherits.as_deref(),
                        "test" => profiles.test.inherits.as_deref(),
                        "bench" => profiles.bench.inherits.as_deref(),
                        _ => unreachable!(),
                    };
                    match builtin {
                        "dev" => {
                            if let Some(parent) = inherits
                                && parent != "dev"
                            {
                                return Err(profile_refused(format!(
                                    "`profile.dev.inherits` cannot inherit from `{parent}`"
                                )));
                            }
                            break;
                        }
                        "release" => {
                            if let Some(parent) = inherits
                                && parent != "release"
                            {
                                return Err(profile_refused(format!(
                                    "`profile.release.inherits` cannot inherit from `{parent}`"
                                )));
                            }
                            break;
                        }
                        "test" => {
                            let parent = inherits.unwrap_or("dev");
                            if parent == "test" {
                                return Err(profile_refused(
                                    "profile inheritance cycle: `profile.test.inherits` cannot inherit from itself",
                                ));
                            }
                            cur = parent.to_string();
                        }
                        "bench" => {
                            let parent = inherits.unwrap_or("release");
                            if parent == "bench" {
                                return Err(profile_refused(
                                    "profile inheritance cycle: `profile.bench.inherits` cannot inherit from itself",
                                ));
                            }
                            cur = parent.to_string();
                        }
                        _ => unreachable!(),
                    }
                } else {
                    validate_profile_name(&cur)?;
                    let Some(item) = profile_table.and_then(|table| table.get(&cur)) else {
                        return Err(profile_refused(format!(
                            "custom profile [profile.{cur}] is not defined in {}",
                            root_manifest.display()
                        )));
                    };
                    let profile = item.as_table_like().expect("validated table");
                    let parsed = parse_profile(profile, &format!("profile.{cur}"), Level::Top)?;
                    let Some(parent) = parsed.inherits.clone() else {
                        return Err(profile_refused(format!(
                            "custom profile [profile.{cur}] must specify `inherits`"
                        )));
                    };
                    if parent == cur {
                        return Err(profile_refused(format!(
                            "profile inheritance cycle: `profile.{cur}.inherits` cannot inherit from itself"
                        )));
                    }
                    profiles.custom.insert(cur, parsed);
                    cur = parent;
                }
            }
        }
    }
    Ok(RootInfo {
        resolver,
        default_members,
        profiles,
    })
}

fn canonical_builtin_profile(name: &str) -> Option<&'static str> {
    match name {
        "dev" => Some("dev"),
        "release" => Some("release"),
        "test" => Some("test"),
        "bench" => Some("bench"),
        _ => None,
    }
}

fn validate_profile_inheritance(profiles: &Profiles) -> Result<()> {
    if let Some(parent) = profiles.dev.inherits.as_deref()
        && parent != "dev"
    {
        return Err(profile_refused(format!(
            "`profile.dev.inherits` cannot inherit from `{parent}`"
        )));
    }
    if let Some(parent) = profiles.release.inherits.as_deref()
        && parent != "release"
    {
        return Err(profile_refused(format!(
            "`profile.release.inherits` cannot inherit from `{parent}`"
        )));
    }
    let test_parent = profiles.test.inherits.as_deref().unwrap_or("dev");
    if test_parent == "test" {
        return Err(profile_refused(
            "`profile.test.inherits` cannot inherit from itself",
        ));
    }
    if canonical_builtin_profile(test_parent).is_none() {
        return Err(profile_refused(format!(
            "`profile.test.inherits` target {test_parent:?} is not dev, release, test, or bench"
        )));
    }
    let bench_parent = profiles.bench.inherits.as_deref().unwrap_or("release");
    if bench_parent == "bench" {
        return Err(profile_refused(
            "`profile.bench.inherits` cannot inherit from itself",
        ));
    }
    if canonical_builtin_profile(bench_parent).is_none() {
        return Err(profile_refused(format!(
            "`profile.bench.inherits` target {bench_parent:?} is not dev, release, test, or bench"
        )));
    }
    if test_parent == "bench" && bench_parent == "test" {
        return Err(profile_refused(
            "profile inheritance cycle between `test` and `bench`",
        ));
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Level {
    Top,
    Nested,
}

fn parse_profile(table: &dyn TableLike, at: &str, level: Level) -> Result<ProfileToml> {
    let mut out = ProfileToml::default();
    let bad = |key: &str| profile_refused(format!("`{at}.{key}` has an unsupported value"));
    for (key, item) in table.iter() {
        match key {
            "opt-level" => {
                let value = match (item.as_integer(), item.as_str()) {
                    (Some(n @ 0..=3), _) => n.to_string(),
                    (_, Some(text @ ("0" | "1" | "2" | "3" | "s" | "z"))) => text.to_string(),
                    _ => return Err(bad(key)),
                };
                out.opt_level = Some(value);
            }
            "debug" => {
                let value = match (item.as_bool(), item.as_integer(), item.as_str()) {
                    (Some(true), _, _) => "2",
                    (Some(false), _, _) => "0",
                    (_, Some(0), _) => "0",
                    (_, Some(1), _) => "1",
                    (_, Some(2), _) => "2",
                    (_, _, Some("none")) => "0",
                    (_, _, Some("limited")) => "1",
                    (_, _, Some("full")) => "2",
                    (_, _, Some("line-tables-only")) => "line-tables-only",
                    (_, _, Some("line-directives-only")) => "line-directives-only",
                    _ => return Err(bad(key)),
                };
                out.debug = Some(value.to_string());
            }
            "debug-assertions" => {
                out.debug_assertions = Some(item.as_bool().ok_or_else(|| bad(key))?)
            }
            "overflow-checks" => {
                out.overflow_checks = Some(item.as_bool().ok_or_else(|| bad(key))?)
            }
            "codegen-units" => {
                let units = item
                    .as_integer()
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|n| *n > 0)
                    .ok_or_else(|| bad(key))?;
                out.codegen_units = Some(units);
            }
            "incremental" => out.incremental = Some(item.as_bool().ok_or_else(|| bad(key))?),
            "strip" => {
                let value = match (item.as_bool(), item.as_str()) {
                    (Some(true), _) => "symbols",
                    (Some(false), _) => "none",
                    (_, Some(text @ ("none" | "debuginfo" | "symbols"))) => text,
                    _ => return Err(bad(key)),
                };
                out.strip = Some(value.to_string());
            }
            "lto" if level == Level::Top => {
                let value = match (item.as_bool(), item.as_str()) {
                    (Some(false), _) => Lto::False,
                    (_, Some("off")) => Lto::Off,
                    (Some(true), _) => Lto::True,
                    (_, Some("fat")) => Lto::Fat,
                    (_, Some("thin")) => Lto::Thin,
                    _ => {
                        return Err(profile_refused(format!(
                            "`{at}.lto` other than off, fat, or thin"
                        )));
                    }
                };
                out.lto = Some(value);
            }
            "panic" if level == Level::Top => {
                let value = item.as_str().ok_or_else(|| bad(key))?;
                if !matches!(value, "unwind" | "abort") {
                    return Err(bad(key));
                }
                out.panic = Some(value.to_string());
            }
            "inherits" if level == Level::Top => {
                let value = item.as_str().ok_or_else(|| bad(key))?;
                validate_profile_name(value)?;
                out.inherits = Some(value.to_string());
            }
            "build-override" if level == Level::Top => {
                let nested = item.as_table_like().ok_or_else(|| bad(key))?;
                out.build_override = Some(Box::new(parse_profile(
                    nested,
                    &format!("{at}.build-override"),
                    Level::Nested,
                )?));
            }
            "package" if level == Level::Top => {
                let packages = item.as_table_like().ok_or_else(|| bad(key))?;
                for (spec, entry) in packages.iter() {
                    let bare = spec == "*"
                        || (!spec.is_empty()
                            && spec
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
                    if !bare {
                        return Err(profile_refused(format!(
                            "package spec {spec:?} in `{at}.package` (only a bare name or \"*\")"
                        )));
                    }
                    let nested = entry.as_table_like().ok_or_else(|| bad(key))?;
                    out.package.insert(
                        spec.to_string(),
                        parse_profile(nested, &format!("{at}.package.{spec}"), Level::Nested)?,
                    );
                }
            }
            _ => {
                return Err(profile_refused(format!("profile key `{at}.{key}`")));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod target_validation_tests {
    use super::*;

    #[test]
    fn duplicate_targets_and_reserved_deps_bin_refused() {
        let host = Host::real();
        let dir = xqua_test_support::scratch("build-manifest-targets");
        std::fs::create_dir_all(dir.join("src")).expect("src");
        std::fs::create_dir_all(dir.join("tests")).expect("tests");
        std::fs::create_dir_all(dir.join("examples")).expect("examples");
        std::fs::write(dir.join("src/a.rs"), "fn main() {}\n").expect("a.rs");
        std::fs::write(dir.join("src/b.rs"), "fn main() {}\n").expect("b.rs");
        std::fs::write(dir.join("tests/t.rs"), "").expect("t.rs");
        std::fs::write(dir.join("examples/e.rs"), "fn main() {}\n").expect("e.rs");

        for (label, toml, needle) in [
            (
                "reserved deps bin",
                "[package]\nname = \"p\"\nversion = \"0.1.0\"\n[[bin]]\nname = \"deps\"\npath = \"src/a.rs\"\n",
                "reserved",
            ),
            (
                "duplicate bin",
                "[package]\nname = \"p\"\nversion = \"0.1.0\"\n[[bin]]\nname = \"app\"\npath = \"src/a.rs\"\n[[bin]]\nname = \"app\"\npath = \"src/b.rs\"\n",
                "duplicate [[bin]]",
            ),
            (
                "duplicate test",
                "[package]\nname = \"p\"\nversion = \"0.1.0\"\n[[test]]\nname = \"t\"\npath = \"tests/t.rs\"\n[[test]]\nname = \"t\"\npath = \"tests/t.rs\"\n",
                "duplicate [[test]]",
            ),
            (
                "duplicate example",
                "[package]\nname = \"p\"\nversion = \"0.1.0\"\n[[example]]\nname = \"e\"\npath = \"examples/e.rs\"\n[[example]]\nname = \"e\"\npath = \"examples/e.rs\"\n",
                "duplicate [[example]]",
            ),
            (
                "duplicate bench",
                "[package]\nname = \"p\"\nversion = \"0.1.0\"\n[[bench]]\nname = \"b\"\npath = \"benches/b.rs\"\n[[bench]]\nname = \"b\"\npath = \"benches/b.rs\"\n",
                "duplicate [[bench]]",
            ),
        ] {
            let manifest_path = dir.join("Cargo.toml");
            std::fs::write(&manifest_path, toml).expect("write Cargo.toml");
            let err = parse_build_manifest(&host, &manifest_path, None).expect_err(label);
            assert!(
                err.message.contains(needle),
                "{label}: unexpected error {}",
                err.message
            );
        }
    }

    #[test]
    fn bench_targets_and_autobenches_discovery() {
        let host = Host::real();
        let dir = xqua_test_support::scratch("build-manifest-benches");
        std::fs::create_dir_all(dir.join("src")).expect("src");
        std::fs::create_dir_all(dir.join("benches/nested")).expect("benches/nested");
        std::fs::write(dir.join("src/lib.rs"), "pub fn f() {}\n").expect("lib.rs");
        std::fs::write(dir.join("benches/custom.rs"), "fn main() {}\n").expect("custom.rs");
        std::fs::write(dir.join("benches/auto_file.rs"), "fn main() {}\n").expect("auto_file.rs");
        std::fs::write(dir.join("benches/nested/main.rs"), "fn main() {}\n").expect("nested");

        let manifest_path = dir.join("Cargo.toml");
        std::fs::write(
            &manifest_path,
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[[bench]]\nname = \"custom\"\nharness = false\nbench = false\n",
        )
        .expect("write Cargo.toml");

        let parsed = parse_build_manifest(&host, &manifest_path, None).expect("parse");
        assert_eq!(parsed.benches.len(), 3);
        assert_eq!(parsed.benches[0].name, "custom");
        assert_eq!(parsed.benches[0].path, PathBuf::from("benches/custom.rs"));
        assert!(!parsed.benches[0].harness);
        assert!(!parsed.benches[0].bench);
        assert_eq!(parsed.benches[1].name, "auto_file");
        assert_eq!(
            parsed.benches[1].path,
            PathBuf::from("benches/auto_file.rs")
        );
        assert!(parsed.benches[1].harness);
        assert!(parsed.benches[1].bench);
        assert_eq!(parsed.benches[2].name, "nested");
        assert_eq!(
            parsed.benches[2].path,
            PathBuf::from("benches/nested/main.rs")
        );
        assert!(parsed.benches[2].harness);
        assert!(parsed.benches[2].bench);

        std::fs::write(
            &manifest_path,
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\nautobenches = false\n\n[[bench]]\nname = \"custom\"\nharness = false\n",
        )
        .expect("write Cargo.toml");
        let disabled = parse_build_manifest(&host, &manifest_path, None).expect("parse");
        assert_eq!(disabled.benches.len(), 1);
        assert_eq!(disabled.benches[0].name, "custom");
        assert!(!disabled.benches[0].harness);
        assert!(disabled.benches[0].bench);
    }
}
