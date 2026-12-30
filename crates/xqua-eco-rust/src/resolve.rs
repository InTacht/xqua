//! Cargo-independent native Rust sparse dependency resolver (PubGrub/CDCL).
//!
//! Pure deterministic resolution using `BTreeMap`/`BTreeSet` only, zero network
//! types, and `#![forbid(unsafe_code)]` inherited from the crate root.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::{Path, PathBuf},
};

use semver::{Version, VersionReq};
use toml_edit::{DocumentMut, Item};
use xqua_os::{Error, Host, Result};

use crate::{
    build_manifest::{BuildDepKind, BuildManifest, FeatureValue, RootInfo},
    lock::{CargoLock, LockPackage, LockSource, LockVersion, PackageId},
    manifest::{
        DepKind, Workspace, is_crates_io_source, normalize, normalize_loopback_registry_url,
        path_closure_manifests,
    },
};

/// Upper bound on CDCL solver steps before failing closed with `lock.solver_limit`.
pub const MAX_SOLVER_STEPS: usize = 1_000_000;

/// Maximum crate index entries queued per parallel prefetch wave.
pub const MAX_INDEX_PREFETCH_BATCH: usize = 64;

/// Cargo resolver behavior version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ResolverVersion {
    /// Legacy unified features across normal, dev, and build dependencies.
    V1,
    /// Split normal vs host (dev/build) feature activation.
    V2,
    /// Split normal vs host feature activation plus MSRV-aware candidate ranking.
    V3,
}

/// One dependency edge from a sparse index version entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexDep {
    /// Dependency table key / rename.
    pub name: String,
    /// Actual crate name (`package` field else `name`).
    pub package: String,
    /// SemVer requirement.
    pub req: VersionReq,
    /// Requested features on the target crate.
    pub features: Vec<String>,
    /// `optional = true`.
    pub optional: bool,
    /// `default-features`.
    pub default_features: bool,
    /// Optional target cfg/triple expression.
    pub target: Option<String>,
    /// Dependency kind (`normal`, `dev`, `build`).
    pub kind: DepKind,
    /// Sparse index `"registry"` field if non-default.
    pub registry: Option<String>,
}

/// One version record parsed from a sparse index file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexCrateVersion {
    /// Crate name.
    pub name: String,
    /// Normalized SemVer version.
    pub vers: Version,
    /// Dependency edges declared by this version.
    pub deps: Vec<IndexDep>,
    /// 64-lowercase-hex SHA-256 checksum.
    pub cksum: String,
    /// Merged `features` and `features2` plus implicit optional-dep features.
    pub features: BTreeMap<String, Vec<FeatureValue>>,
    /// Whether this version is yanked.
    pub yanked: bool,
    /// `package.links` value, if any.
    pub links: Option<String>,
    /// `package.rust-version` normalized to SemVer, if present.
    pub rust_version: Option<Version>,
}

/// Network-free index abstraction implemented by `xqua-fetch::index_client`.
pub trait IndexSource {
    /// Canonical `LockSource` wire/model for packages from this registry.
    fn lock_source(&self) -> LockSource;
    /// Return all parsed versions (`v <= 2`) sorted descending by `vers`, or
    /// empty if crate exists with no supported versions, or `registry.index_missing`.
    fn versions(&mut self, crate_name: &str) -> Result<&[IndexCrateVersion]>;
    /// Optional hint allowing bounded parallel prefetch before solver propagation.
    fn prefetch(&mut self, crate_names: &[String]) -> Result<()>;
}

/// Parsed `-p <SPEC>` update selector (`<name>`, `<name>@<ver>`, or `<name>:<ver>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateSpec {
    /// Crate name.
    pub name: String,
    /// Optional exact version pin.
    pub version: Option<Version>,
}

impl UpdateSpec {
    /// Parse `<name>`, `<name>@<ver>`, or `<name>:<ver>` (matching Cargo package-id specs).
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('-') {
            return Err(Error::usage(
                "lock.bad_arg",
                format!("invalid package spec {raw:?}"),
            ));
        }
        let split = trimmed.split_once('@').or_else(|| trimmed.split_once(':'));
        match split {
            None => {
                if !is_valid_pkg_name(trimmed) {
                    return Err(Error::usage(
                        "lock.bad_arg",
                        format!("invalid package spec {raw:?}"),
                    ));
                }
                Ok(Self {
                    name: trimmed.to_string(),
                    version: None,
                })
            }
            Some((name, ver_str)) => {
                if !is_valid_pkg_name(name) || ver_str.is_empty() {
                    return Err(Error::usage(
                        "lock.bad_arg",
                        format!("invalid package spec {raw:?}"),
                    ));
                }
                let version = Version::parse(ver_str).map_err(|e| {
                    Error::usage(
                        "lock.bad_arg",
                        format!("invalid version in package spec {raw:?}: {e}"),
                    )
                })?;
                Ok(Self {
                    name: name.to_string(),
                    version: Some(version),
                })
            }
        }
    }
}

fn is_valid_pkg_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Inputs to native dependency resolution.
#[derive(Clone, Debug)]
pub struct ResolveRequest<'a> {
    /// Loaded workspace.
    pub workspace: &'a Workspace,
    /// Root manifest metadata (`resolver`, `default-members`, profiles).
    pub root_info: &'a RootInfo,
    /// Parsed `BuildManifest` for every workspace member and reachable path dep.
    pub path_packages: Vec<BuildManifest>,
    /// Existing `Cargo.lock`, when present.
    pub existing_lock: Option<&'a CargoLock>,
    /// `true` for `xqua lock --generate` (fresh v4 resolution ignoring existing lock).
    pub generate_fresh: bool,
    /// Package specs passed via `-p`.
    pub update_specs: Vec<UpdateSpec>,
    /// Exact target version passed via `--precise`.
    pub precise: Option<Version>,
    /// Optional MSRV cap for `ResolverVersion::V3`.
    pub msrv_cap: Option<Version>,
}

/// Result of native dependency resolution.
#[derive(Clone, Debug)]
pub struct ResolveOutcome {
    /// Canonical resolved lockfile model.
    pub lock: CargoLock,
    /// Number of packages in `lock.packages`.
    pub resolved_crates: usize,
    /// Effective Cargo resolver version used.
    pub resolver_version: ResolverVersion,
}

/// SemVer compatibility bucket used as the solver identity granularity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CompatBucket {
    /// `0.0.p`
    ZeroZeroPatch(u64),
    /// `0.m.*` where `m > 0`
    ZeroMinor(u64),
    /// `M.*.*` where `M > 0`
    Major(u64),
}

impl CompatBucket {
    fn from_version(v: &Version) -> Self {
        if v.major > 0 {
            Self::Major(v.major)
        } else if v.minor > 0 {
            Self::ZeroMinor(v.minor)
        } else {
            Self::ZeroZeroPatch(v.patch)
        }
    }
}

/// Verify that the workspace, existing lockfile, `.cargo/config*`, and env vars
/// stay within the native sparse resolver's supported surface.
pub fn preflight_native_support(
    host: &Host<'_>,
    workspace: &Workspace,
    existing_lock: Option<&CargoLock>,
    generate_fresh: bool,
    allow_custom_registry_url: Option<&str>,
) -> Result<()> {
    let allowed_custom_norm = match allow_custom_registry_url {
        None => None,
        Some(url) => {
            let trimmed = url.trim().trim_end_matches('/');
            if trimmed == "https://index.crates.io" {
                None
            } else {
                let norm = normalize_loopback_registry_url(url).ok_or_else(|| {
                    Error::operational(
                        "conformance.registry_unsupported",
                        format!(
                            "custom registry {url:?} is not supported by native resolver; rerun with --via cargo"
                        ),
                    )
                })?;
                Some(norm)
            }
        }
    };

    let member_dirs: BTreeSet<PathBuf> = workspace
        .members
        .iter()
        .map(|m| canon_or_norm(host, &m.dir))
        .collect();
    let closure = path_closure_manifests(host, workspace)?;
    for (pkg_dir, _own_ws_root, manifest) in &closure {
        let is_member = member_dirs.contains(pkg_dir);
        for dep in &manifest.dependencies {
            if dep.kind == DepKind::Dev && !is_member {
                continue;
            }
            if dep.git.is_some() {
                return Err(Error::operational(
                    "conformance.git_unsupported",
                    format!(
                        "{}: dependency `{}` uses git, which is unsupported by native resolver; rerun with --via cargo",
                        manifest.path.display(),
                        dep.name
                    ),
                ));
            }
            if let Some(reg) = &dep.registry
                && reg != "crates-io"
            {
                return Err(Error::operational(
                    "conformance.registry_unsupported",
                    format!(
                        "{}: dependency `{}` uses alternate registry `{reg}`, which is unsupported by native resolver; rerun with --via cargo",
                        manifest.path.display(),
                        dep.name
                    ),
                ));
            }
        }
    }

    for patch in &workspace.patches {
        let source_ok = crate::manifest::is_crates_io_patch_source(&patch.source)
            || allowed_custom_norm.as_deref().is_some_and(|allowed| {
                normalize_loopback_registry_url(&patch.source).as_deref() == Some(allowed)
            });
        if !source_ok {
            return Err(Error::operational(
                "conformance.registry_unsupported",
                format!(
                    "{}: [patch.{}] targets unsupported registry; rerun with --via cargo",
                    workspace.manifest_path.display(),
                    patch.source
                ),
            ));
        }
        if let Some(reg) = &patch.registry
            && reg != "crates-io"
            && allowed_custom_norm.as_deref().is_none_or(|allowed| {
                normalize_loopback_registry_url(reg).as_deref() != Some(allowed)
            })
        {
            return Err(Error::operational(
                "conformance.registry_unsupported",
                format!(
                    "{}: [patch.{}.{}] targets alternate registry `{reg}`; rerun with --via cargo",
                    workspace.manifest_path.display(),
                    patch.source,
                    patch.name
                ),
            ));
        }
    }

    if !generate_fresh && let Some(lock) = existing_lock {
        for pkg in &lock.packages {
            if pkg.replace.is_some() {
                return Err(Error::operational(
                    "conformance.replace_unsupported",
                    format!(
                        "existing Cargo.lock package `{} {}` uses replace; rerun with --via cargo",
                        pkg.name, pkg.version
                    ),
                ));
            }
            if let Some(source) = &pkg.source {
                match source {
                    LockSource::Git { .. } => {
                        return Err(Error::operational(
                            "conformance.git_unsupported",
                            format!(
                                "existing Cargo.lock package `{} {}` uses git; rerun with --via cargo",
                                pkg.name, pkg.version
                            ),
                        ));
                    }
                    LockSource::Registry { .. } => {
                        if !is_crates_io_source(source) {
                            return Err(Error::operational(
                                "conformance.registry_unsupported",
                                format!(
                                    "existing Cargo.lock package `{} {}` uses an alternate registry; rerun with --via cargo",
                                    pkg.name, pkg.version
                                ),
                            ));
                        }
                    }
                    LockSource::Sparse { url, .. } => {
                        let custom_ok = allowed_custom_norm.as_deref().is_some_and(|allowed| {
                            normalize_loopback_registry_url(url).as_deref() == Some(allowed)
                        });
                        if !is_crates_io_source(source) && !custom_ok {
                            return Err(Error::operational(
                                "conformance.registry_unsupported",
                                format!(
                                    "existing Cargo.lock package `{} {}` uses an alternate registry; rerun with --via cargo",
                                    pkg.name, pkg.version
                                ),
                            ));
                        }
                    }
                }
            }
        }
    }

    scan_cargo_configs(host, &workspace.root)?;
    scan_cargo_env_overrides()?;
    Ok(())
}

fn canon_or_norm(host: &Host<'_>, path: &Path) -> PathBuf {
    host.fs
        .canonicalize(path)
        .map(xqua_os::simplify_windows_verbatim)
        .unwrap_or_else(|_| normalize(path))
}

fn scan_cargo_configs(host: &Host<'_>, workspace_root: &Path) -> Result<()> {
    let mut candidates = BTreeSet::new();
    for start in [
        normalize(workspace_root),
        canon_or_norm(host, workspace_root),
    ] {
        let mut cur = start;
        loop {
            candidates.insert(cur.join(".cargo/config.toml"));
            candidates.insert(cur.join(".cargo/config"));
            if !cur.pop() {
                break;
            }
        }
    }
    let cargo_home = std::env::var_os("CARGO_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".cargo"))
        });
    if let Some(ch) = cargo_home {
        candidates.insert(ch.join("config.toml"));
        candidates.insert(ch.join("config"));
    }

    for path in candidates {
        let bytes = match host.fs.read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => continue,
        };
        let text = std::str::from_utf8(&bytes).map_err(|_| {
            Error::operational(
                "conformance.config_override_unsupported",
                format!(
                    "{}: non-UTF-8 Cargo config is unsupported by native resolver; rerun with --via cargo",
                    path.display()
                ),
            )
        })?;
        let doc = text.parse::<DocumentMut>().map_err(|e| {
            Error::operational(
                "conformance.config_override_unsupported",
                format!(
                    "{}: failed to parse Cargo config ({e}); rerun with --via cargo",
                    path.display()
                ),
            )
        })?;
        if doc.get("patch").is_some() {
            return Err(Error::operational(
                "conformance.patch_unsupported",
                format!(
                    "{}: [patch] in Cargo config is unsupported by native resolver; rerun with --via cargo",
                    path.display()
                ),
            ));
        }
        if doc
            .get("source")
            .and_then(Item::as_table_like)
            .is_some_and(|t| !t.is_empty())
        {
            return Err(Error::operational(
                "conformance.config_override_unsupported",
                format!(
                    "{}: [source] override in Cargo config is unsupported by native resolver; rerun with --via cargo",
                    path.display()
                ),
            ));
        }
        if let Some(registries) = doc.get("registries").and_then(Item::as_table_like)
            && !is_only_crates_io_sparse_protocol(registries)
        {
            return Err(Error::operational(
                "conformance.config_override_unsupported",
                format!(
                    "{}: [registries] override in Cargo config is unsupported by native resolver; rerun with --via cargo",
                    path.display()
                ),
            ));
        }
    }
    Ok(())
}

fn is_only_crates_io_sparse_protocol(registries: &dyn toml_edit::TableLike) -> bool {
    if registries.is_empty() {
        return true;
    }
    if registries.len() != 1 {
        return false;
    }
    let Some(crates_io) = registries.get("crates-io").and_then(Item::as_table_like) else {
        return false;
    };
    crates_io.len() == 1
        && crates_io
            .get("protocol")
            .and_then(Item::as_str)
            .is_some_and(|p| p == "sparse")
}

fn scan_cargo_env_overrides() -> Result<()> {
    let vars: BTreeMap<String, String> = std::env::vars().collect();
    for (key, value) in vars {
        let upper = key.to_ascii_uppercase();
        if upper == "CARGO_REGISTRIES_CRATES_IO_PROTOCOL" && value.eq_ignore_ascii_case("sparse") {
            continue;
        }
        if upper.starts_with("CARGO_SOURCE_")
            || upper.starts_with("CARGO_REGISTRIES_")
            || upper.starts_with("CARGO_PATCH_")
        {
            return Err(Error::operational(
                "conformance.config_override_unsupported",
                format!(
                    "environment override `{key}` is unsupported by native resolver; rerun with --via cargo"
                ),
            ));
        }
    }
    Ok(())
}

/// Select the Cargo resolver version (`V1` / `V2` / `V3`) from the root config,
/// else from the edition of the root package.
///
/// ceiling: a virtual workspace without `resolver` gets the default of its
/// highest member edition, where cargo uses `V1`, so that `xqua lock` keeps the
/// result of earlier releases, revisit: when the native engine supports
/// resolver 1.
pub fn select_resolver_version(
    workspace: &Workspace,
    root_info: &RootInfo,
    path_packages: &[BuildManifest],
) -> Result<ResolverVersion> {
    if let Some(raw) = &root_info.resolver {
        return match raw.as_str() {
            "1" => Ok(ResolverVersion::V1),
            "2" => Ok(ResolverVersion::V2),
            "3" => Ok(ResolverVersion::V3),
            other => Err(Error::operational(
                "manifest.parse",
                format!("unsupported workspace resolver {other:?}"),
            )),
        };
    }
    let edition_in = |dir: &Path| {
        let dir = normalize(dir);
        path_packages
            .iter()
            .find(|pkg| normalize(&pkg.dir) == dir)
            .map(|pkg| pkg.edition.parse::<u32>().unwrap_or(2015))
    };
    let edition = edition_in(&workspace.root).or_else(|| {
        workspace
            .members
            .iter()
            .filter_map(|member| edition_in(&member.dir))
            .max()
    });
    Ok(match edition.unwrap_or(2015) {
        2024.. => ResolverVersion::V3,
        2021.. => ResolverVersion::V2,
        _ => ResolverVersion::V1,
    })
}

/// Parse an MSRV string such as `"1.85"` or `"1.85.0"` into a `semver::Version`.
pub fn parse_msrv(raw: &str) -> Option<Version> {
    let trimmed = raw.trim();
    if let Ok(v) = Version::parse(trimmed) {
        return Some(v);
    }
    let mut parts = trimmed.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(Version::new(major, minor, 0))
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PkgSource {
    Path(PathBuf),
    Registry,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PkgKey {
    name: String,
    source: PkgSource,
    bucket: CompatBucket,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SelKey {
    parent: PkgKey,
    parent_ver: usize,
    dep_idx: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Atom {
    Pkg(PkgKey, usize),
    Sel(SelKey, CompatBucket),
}

#[derive(Clone, Debug)]
struct SolverDep {
    name: String,
    package: String,
    req: VersionReq,
    path: Option<PathBuf>,
    features: Vec<String>,
    optional: bool,
    default_features: bool,
    registry: Option<String>,
    is_dev: bool,
}

#[derive(Clone, Debug)]
struct SolverPkgVer {
    name: String,
    vers: Version,
    source: PkgSource,
    checksum: Option<String>,
    deps: Vec<SolverDep>,
    features: BTreeMap<String, Vec<FeatureValue>>,
    links: Option<String>,
    is_workspace_member: bool,
}

#[derive(Clone, Debug)]
struct Policy {
    resolver_version: ResolverVersion,
    msrv_cap: Option<Version>,
    /// Locked versions from `existing_lock` keyed by `(name, bucket)` for crates
    /// NOT targeted by `update_specs`. Ranked first and exempt from yanked checks.
    locked_preferred: BTreeMap<(String, CompatBucket), BTreeSet<Version>>,
    /// A dependency that `locked_preferred` satisfies uses nothing else, so that
    /// an update of one crate does not move another one.
    pin_locked: bool,
    /// `--precise <VER>` restrictions keyed by `(name, optional_bucket)`.
    precise_pins: BTreeMap<(String, Option<CompatBucket>), Version>,
    /// Buckets disallowed because `--precise <VER>` moved the single locked
    /// package to another compatibility bucket.
    disallowed_buckets: BTreeSet<(String, CompatBucket)>,
}

impl Policy {
    fn build(request: &ResolveRequest<'_>, resolver_version: ResolverVersion) -> Result<Self> {
        let mut locked_preferred: BTreeMap<(String, CompatBucket), BTreeSet<Version>> =
            BTreeMap::new();
        let mut precise_pins = BTreeMap::new();
        let mut disallowed_buckets = BTreeSet::new();

        if !request.generate_fresh
            && !request.update_specs.is_empty()
            && request.existing_lock.is_none()
        {
            return Err(Error::operational(
                "lock.missing",
                "Cargo.lock does not exist",
            ));
        }

        if let Some(lock) = request.existing_lock
            && !request.generate_fresh
            && !request.update_specs.is_empty()
        {
            for spec in &request.update_specs {
                let lock_matches: Vec<&LockPackage> = lock
                    .packages
                    .iter()
                    .filter(|p| {
                        p.name == spec.name && spec.version.as_ref().is_none_or(|v| &p.version == v)
                    })
                    .collect();
                let path_matches = request.path_packages.iter().any(|p| {
                    p.name == spec.name && spec.version.as_ref().is_none_or(|v| &p.version == v)
                });
                if lock_matches.is_empty() && !path_matches {
                    return Err(Error::operational(
                        "lock.package_not_found",
                        format!("package specification `{}` matched no packages", spec.name),
                    ));
                }
                if request.precise.is_some() && spec.version.is_none() && lock_matches.len() > 1 {
                    return Err(Error::operational(
                        "lock.ambiguous_package_spec",
                        format!(
                            "specification `{}` is ambiguous; multiple versions exist in Cargo.lock",
                            spec.name
                        ),
                    ));
                }
                if let Some(prec) = &request.precise {
                    let target_bucket = CompatBucket::from_version(prec);
                    let spec_bucket = spec.version.as_ref().map(CompatBucket::from_version);
                    if let Some(sb) = spec_bucket {
                        if sb != target_bucket {
                            disallowed_buckets.insert((spec.name.clone(), sb));
                        }
                    } else {
                        for m in &lock_matches {
                            let lb = CompatBucket::from_version(&m.version);
                            if lb != target_bucket {
                                disallowed_buckets.insert((spec.name.clone(), lb));
                            }
                        }
                    }
                    precise_pins.insert((spec.name.clone(), spec_bucket), prec.clone());
                }
            }

            let unlocked_all: BTreeSet<String> = request
                .update_specs
                .iter()
                .filter(|s| s.version.is_none())
                .map(|s| s.name.clone())
                .collect();
            let unlocked_buckets: BTreeSet<(String, CompatBucket)> = request
                .update_specs
                .iter()
                .filter_map(|s| {
                    s.version
                        .as_ref()
                        .map(|v| (s.name.clone(), CompatBucket::from_version(v)))
                })
                .collect();

            for pkg in &lock.packages {
                if pkg.source.is_none() {
                    continue;
                }
                let bucket = CompatBucket::from_version(&pkg.version);
                if unlocked_all.contains(&pkg.name)
                    || unlocked_buckets.contains(&(pkg.name.clone(), bucket))
                {
                    continue;
                }
                locked_preferred
                    .entry((pkg.name.clone(), bucket))
                    .or_default()
                    .insert(pkg.version.clone());
            }
        }

        let msrv_cap = request.msrv_cap.clone().or_else(|| {
            if resolver_version == ResolverVersion::V3 {
                // Fall back to the highest declared member MSRV if caller didn't pass one.
                request
                    .path_packages
                    .iter()
                    .filter_map(|p| p.rust_version.as_deref().and_then(parse_msrv))
                    .max()
            } else {
                None
            }
        });

        Ok(Self {
            resolver_version,
            msrv_cap,
            pin_locked: !locked_preferred.is_empty(),
            locked_preferred,
            precise_pins,
            disallowed_buckets,
        })
    }

    fn version_permitted(&self, crate_name: &str, ver: &IndexCrateVersion) -> bool {
        let bucket = CompatBucket::from_version(&ver.vers);
        if self
            .disallowed_buckets
            .contains(&(crate_name.to_string(), bucket))
        {
            return false;
        }
        if let Some(prec) = self
            .precise_pins
            .get(&(crate_name.to_string(), Some(bucket)))
            .or_else(|| self.precise_pins.get(&(crate_name.to_string(), None)))
        {
            if &ver.vers == prec {
                return true;
            }
            if CompatBucket::from_version(prec) == bucket
                || self
                    .precise_pins
                    .contains_key(&(crate_name.to_string(), None))
            {
                return false;
            }
        }
        if !ver.yanked {
            return true;
        }
        self.locked_preferred
            .get(&(crate_name.to_string(), bucket))
            .is_some_and(|set| set.contains(&ver.vers))
    }

    /// Versions of the existing lock that an update has to prefer.
    fn locked(&self, crate_name: &str, bucket: CompatBucket) -> Option<&BTreeSet<Version>> {
        self.locked_preferred.get(&(crate_name.to_string(), bucket))
    }

    fn rank_versions(
        &self,
        crate_name: &str,
        bucket: CompatBucket,
        slice: &[IndexCrateVersion],
        indices: &BTreeSet<usize>,
    ) -> Vec<usize> {
        let mut ranked: Vec<usize> = indices.iter().copied().collect();
        let locked = self.locked(crate_name, bucket);
        ranked.sort_by(|&a, &b| {
            let va = &slice[a];
            let vb = &slice[b];
            // 1. Locked version from existing Cargo.lock first (if untouched by -p).
            let a_locked = locked.is_some_and(|set| set.contains(&va.vers));
            let b_locked = locked.is_some_and(|set| set.contains(&vb.vers));
            b_locked
                .cmp(&a_locked)
                // 2. Under V3 with MSRV cap, versions with rust_version <= msrv_cap (or None) come first.
                .then_with(|| {
                    if self.resolver_version == ResolverVersion::V3
                        && let Some(cap) = &self.msrv_cap
                    {
                        let a_msrv_ok = va.rust_version.as_ref().is_none_or(|rv| rv <= cap);
                        let b_msrv_ok = vb.rust_version.as_ref().is_none_or(|rv| rv <= cap);
                        b_msrv_ok.cmp(&a_msrv_ok)
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
                // 3. Non-yanked before yanked.
                .then_with(|| va.yanked.cmp(&vb.yanked))
                // 4. Canonical index slice order (smallest index = newest SemVer).
                .then_with(|| a.cmp(&b))
        });
        ranked
    }

    fn rank_buckets(
        &self,
        crate_name: &str,
        slice: &[IndexCrateVersion],
        bucket_matches: &BTreeMap<CompatBucket, BTreeSet<usize>>,
    ) -> Vec<CompatBucket> {
        let mut buckets: Vec<CompatBucket> = bucket_matches.keys().copied().collect();
        buckets.sort_by(|&ba, &bb| {
            let a_locked = self
                .locked_preferred
                .contains_key(&(crate_name.to_string(), ba));
            let b_locked = self
                .locked_preferred
                .contains_key(&(crate_name.to_string(), bb));
            b_locked
                .cmp(&a_locked)
                .then_with(|| {
                    if self.resolver_version == ResolverVersion::V3
                        && let Some(cap) = &self.msrv_cap
                    {
                        let a_msrv = bucket_matches[&ba]
                            .iter()
                            .any(|&i| slice[i].rust_version.as_ref().is_none_or(|rv| rv <= cap));
                        let b_msrv = bucket_matches[&bb]
                            .iter()
                            .any(|&i| slice[i].rust_version.as_ref().is_none_or(|rv| rv <= cap));
                        b_msrv.cmp(&a_msrv)
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
                // Newest compatibility bucket first.
                .then_with(|| bb.cmp(&ba))
        });
        buckets
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ReasonId(usize);

#[derive(Clone, Debug)]
enum ReasonEntry {
    Root,
    Atoms(Vec<Atom>),
    Union(Vec<ReasonId>),
}

#[derive(Clone, Debug)]
struct PkgState {
    allow_absent: bool,
    allow_absent_reason: Option<ReasonId>,
    versions: BTreeSet<usize>,
    all_versions: BTreeSet<usize>,
    pruned_reasons: BTreeMap<usize, ReasonId>,
    assigned: Option<usize>,
    assigned_level: u32,
    assigned_reason: Option<ReasonId>,
}

#[derive(Clone, Debug)]
struct SelState {
    allow_absent: bool,
    allow_absent_reason: Option<ReasonId>,
    buckets: BTreeSet<CompatBucket>,
    all_buckets: BTreeSet<CompatBucket>,
    bucket_order: Vec<CompatBucket>,
    pruned_reasons: BTreeMap<CompatBucket, ReasonId>,
    assigned: Option<CompatBucket>,
    assigned_level: u32,
    assigned_reason: Option<ReasonId>,
}

#[derive(Clone, Debug)]
struct SingleEdgeRule {
    parent: PkgKey,
    parent_ver: usize,
    child: PkgKey,
    valid_set: BTreeSet<usize>,
    desc: String,
}

#[derive(Clone, Debug)]
struct MultiEdgeRule {
    /// Needed only while [`OptionalEdges`] names it, not with every parent.
    optional: bool,
    buckets: BTreeMap<CompatBucket, (PkgKey, BTreeSet<usize>)>,
    desc: String,
}

/// Active optional dependencies, `(parent, parent_ver, dep_idx)`, each with the
/// assigned atoms that activate it.
type OptionalEdges = BTreeMap<(PkgKey, usize, usize), BTreeSet<Atom>>;

#[derive(Clone, Debug)]
struct Nogood {
    atoms: Vec<Atom>,
    reason_desc: String,
}

#[derive(Clone, Debug)]
enum TrailOp {
    PkgAllowAbsent {
        key: PkgKey,
        prev_allow: bool,
        prev_reason: Option<ReasonId>,
    },
    PkgPrune {
        key: PkgKey,
        ver: usize,
    },
    PkgAssign {
        key: PkgKey,
    },
    SelAllowAbsent {
        key: SelKey,
        prev_allow: bool,
        prev_reason: Option<ReasonId>,
    },
    SelPrune {
        key: SelKey,
        bucket: CompatBucket,
    },
    SelAssign {
        key: SelKey,
    },
}

#[derive(Clone, Debug)]
struct Conflict {
    atoms: BTreeSet<Atom>,
    summary: String,
}

/// A package and one of its features, or `None` for what it always needs, with
/// the assigned atoms that activate it.
type FeatureStep = (PkgKey, Option<String>, BTreeSet<Atom>);

/// State of [`Solver::active_features`].
struct FeaturePass<'s, 'a> {
    solver: &'s Solver<'a>,
    edges: OptionalEdges,
    conflict: Option<Conflict>,
    seen: BTreeSet<(PkgKey, Option<String>)>,
    queue: VecDeque<FeatureStep>,
}

impl FeaturePass<'_, '_> {
    fn visit(&mut self, key: &PkgKey, feature: Option<&str>, why: &BTreeSet<Atom>) {
        let ver = self.solver.pkgs[key].assigned.expect("active package");
        let spv = self.solver.pkg_ver(key, ver);
        let Some(feature) = feature else {
            for (dep_idx, dep) in spv.deps.iter().enumerate() {
                if !dep.optional {
                    self.follow(key, ver, dep_idx, None, why);
                }
            }
            return;
        };
        let values = spv.features.get(feature);
        let itself = FeatureValue::Feature(feature.to_string());
        let Some(values) = values.filter(|values| !values.contains(&itself)) else {
            self.conflict.get_or_insert_with(|| Conflict {
                atoms: why.clone(),
                summary: format!(
                    "`{} {}` does not have feature `{feature}`",
                    spv.name, spv.vers
                ),
            });
            return;
        };
        let mut turn_on = |feature: &str| {
            let step = (key.clone(), Some(feature.to_string()), why.clone());
            self.queue.push_back(step);
        };
        for value in values {
            if let FeatureValue::Feature(name) = value {
                turn_on(name);
            }
            // `dep/feature` also turns on the feature `dep` of this package.
            if let FeatureValue::DepFeature {
                dep, weak: false, ..
            } = value
                && spv.features.contains_key(dep)
                && spv.deps.iter().any(|d| d.optional && d.name == *dep)
            {
                turn_on(dep);
            }
        }
        for value in values {
            let (name, sub) = match value {
                FeatureValue::Feature(_) => continue,
                FeatureValue::Dep(name) => (name, None),
                FeatureValue::DepFeature { dep, feature, .. } => (dep, Some(feature.as_str())),
            };
            // No match is no error: it can name a dev-dependency of a package that
            // is no member. Truly unknown names are refused by `has_valid_features`.
            for (dep_idx, dep) in spv.deps.iter().enumerate() {
                if dep.name == *name {
                    self.follow(key, ver, dep_idx, sub, why);
                }
            }
        }
    }

    /// Activate a dependency, with `feature` in addition to those it declares.
    fn follow(
        &mut self,
        parent: &PkgKey,
        ver: usize,
        dep_idx: usize,
        feature: Option<&str>,
        why: &BTreeSet<Atom>,
    ) {
        let solver = self.solver;
        let dep = &solver.pkg_ver(parent, ver).deps[dep_idx];
        if dep.optional {
            let edge = (parent.clone(), ver, dep_idx);
            self.edges.entry(edge).or_insert_with(|| why.clone());
        }
        let Some((child, child_ver, choice)) = solver.dep_target(parent, ver, dep_idx) else {
            return;
        };
        let mut why = why.clone();
        let assigned = Atom::Pkg(child.clone(), child_ver);
        let atoms = choice.into_iter().chain([assigned]);
        why.extend(atoms.filter(|atom| solver.atom_level(atom) > 0));
        self.queue.push_back((child.clone(), None, why.clone()));
        let has_default = || {
            let features = &solver.pkg_ver(&child, child_ver).features;
            features.contains_key("default")
        };
        let default = (dep.default_features && has_default()).then_some("default");
        let declared = dep.features.iter().map(String::as_str);
        for name in declared.chain(feature).chain(default) {
            let step = (child.clone(), Some(name.to_string()), why.clone());
            self.queue.push_back(step);
        }
    }
}

struct Solver<'a> {
    policy: Policy,
    index: &'a mut dyn IndexSource,
    active_lock_source: LockSource,
    registry_urls_eq: Vec<String>,
    /// Path packages keyed by normalized directory.
    path_by_dir: BTreeMap<PathBuf, (PkgKey, SolverPkgVer)>,
    /// Patched path directories keyed by target crate name.
    patched_paths: BTreeMap<String, Vec<PathBuf>>,
    /// Patched registry version requirements keyed by target crate name.
    patched_registry: BTreeMap<String, Vec<VersionReq>>,
    /// Resolved `path_by_dir` keys for every path patch in `[patch]`.
    patch_specs_path_dirs: Vec<PathBuf>,
    /// Cached registry crate index slices sorted descending by `vers`.
    crate_indices: BTreeMap<String, Vec<IndexCrateVersion>>,
    /// Converted `SolverPkgVer` for registry crates, keyed by `(name, idx)`.
    registry_vers: BTreeMap<(String, usize), SolverPkgVer>,
    /// Solver package domain state.
    pkgs: BTreeMap<PkgKey, PkgState>,
    /// Multi-bucket selector state.
    sels: BTreeMap<SelKey, SelState>,
    /// Links index: `links_name -> Vec<(PkgKey, ver_idx)>`.
    links_index: BTreeMap<String, BTreeSet<(PkgKey, usize)>>,
    /// Expanded `(PkgKey, ver_idx)` pairs.
    expanded: BTreeSet<(PkgKey, usize)>,
    /// Edge rules keyed by index.
    single_rules: Vec<SingleEdgeRule>,
    multi_rules: BTreeMap<SelKey, MultiEdgeRule>,
    /// Learned nogoods (excluding conjunction of all atoms).
    nogoods: Vec<Nogood>,
    /// Unit nogoods (at level 0).
    unit_bans: BTreeSet<Atom>,
    /// Reason arena.
    reasons: Vec<ReasonEntry>,
    /// Undo trail and decision-level checkpoints.
    trail: Vec<TrailOp>,
    true_atoms: Vec<(Atom, u32)>,
    atom_trail_pos: BTreeMap<Atom, usize>,
    level_checkpoints: Vec<(
        usize, // trail_len
        usize, // true_len
        usize, // reasons_len
    )>,
    current_level: u32,
    steps: usize,
    /// Last level-0 conflict explanation for `lock.unresolvable`.
    last_conflict_summary: String,
}

impl<'a> Solver<'a> {
    fn new(
        request: &ResolveRequest<'_>,
        policy: Policy,
        index: &'a mut dyn IndexSource,
    ) -> Result<Self> {
        let active_lock_source = index.lock_source();
        let mut registry_urls_eq = Vec::new();
        match &active_lock_source {
            LockSource::Registry { url, .. } => {
                registry_urls_eq.push(url.clone());
                if url == "https://github.com/rust-lang/crates.io-index" {
                    registry_urls_eq.push("https://index.crates.io/".to_string());
                    registry_urls_eq.push("https://index.crates.io".to_string());
                }
            }
            LockSource::Sparse { url, .. } => {
                registry_urls_eq.push(url.trim_end_matches('/').to_string());
                if is_crates_io_source(&active_lock_source) {
                    registry_urls_eq
                        .push("https://github.com/rust-lang/crates.io-index".to_string());
                }
            }
            LockSource::Git { .. } => {}
        }

        let member_dirs: BTreeSet<PathBuf> = request
            .workspace
            .members
            .iter()
            .map(|m| normalize(&m.dir))
            .collect();

        let mut path_by_dir = BTreeMap::new();
        for pkg in &request.path_packages {
            let dir = normalize(&pkg.dir);
            let is_member = member_dirs.contains(&dir);
            let pkg_key = PkgKey {
                name: pkg.name.clone(),
                source: PkgSource::Path(dir.clone()),
                bucket: CompatBucket::from_version(&pkg.version),
            };
            let deps = pkg
                .deps
                .iter()
                .filter(|d| is_member || d.kind != BuildDepKind::Dev)
                .map(|d| SolverDep {
                    name: d.name.clone(),
                    package: d.package.clone(),
                    req: d.version_req.clone().unwrap_or(VersionReq::STAR),
                    path: d.path.as_ref().map(|p| normalize(p)),
                    features: d.features.clone(),
                    optional: d.optional,
                    default_features: d.default_features,
                    registry: None,
                    is_dev: d.kind == BuildDepKind::Dev,
                })
                .collect();
            let spv = SolverPkgVer {
                name: pkg.name.clone(),
                vers: pkg.version.clone(),
                source: PkgSource::Path(dir.clone()),
                checksum: None,
                deps,
                features: pkg.features.clone(),
                links: pkg.links.clone(),
                is_workspace_member: is_member,
            };
            path_by_dir.insert(dir, (pkg_key, spv));
        }

        // Defensive fallback if caller constructed ResolveRequest with empty path_packages.
        for member in &request.workspace.members {
            let dir = normalize(&member.dir);
            path_by_dir.entry(dir.clone()).or_insert_with(|| {
                let pkg_key = PkgKey {
                    name: member.name.clone(),
                    source: PkgSource::Path(dir.clone()),
                    bucket: CompatBucket::from_version(&member.version),
                };
                let deps = member
                    .dependencies
                    .iter()
                    .map(|d| SolverDep {
                        name: d.name.clone(),
                        package: d.package.clone(),
                        req: d.version_req.clone().unwrap_or(VersionReq::STAR),
                        path: d.path.as_ref().map(|p| normalize(p)),
                        features: Vec::new(),
                        optional: false,
                        default_features: true,
                        registry: d.registry.clone(),
                        is_dev: d.kind == DepKind::Dev,
                    })
                    .collect();
                let spv = SolverPkgVer {
                    name: member.name.clone(),
                    vers: member.version.clone(),
                    source: PkgSource::Path(dir),
                    checksum: None,
                    deps,
                    features: BTreeMap::new(),
                    links: None,
                    is_workspace_member: true,
                };
                (pkg_key, spv)
            });
        }

        let mut patched_paths: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
        let mut patched_registry: BTreeMap<String, Vec<VersionReq>> = BTreeMap::new();
        let mut patch_specs_path_dirs = Vec::new();
        for patch in &request.workspace.patches {
            if let Some(raw_dir) = &patch.path {
                let norm = normalize(raw_dir);
                let matched_dir = if path_by_dir.contains_key(&norm) {
                    Some(norm)
                } else {
                    std::fs::canonicalize(raw_dir)
                        .ok()
                        .map(xqua_os::simplify_windows_verbatim)
                        .filter(|canon| path_by_dir.contains_key(canon))
                };
                if let Some(dir) = matched_dir {
                    let (_, spv) = &path_by_dir[&dir];
                    patched_paths
                        .entry(spv.name.clone())
                        .or_default()
                        .push(dir.clone());
                    patch_specs_path_dirs.push(dir);
                }
            } else if let Some(req) = &patch.version_req {
                patched_registry
                    .entry(patch.package.clone())
                    .or_default()
                    .push(req.clone());
            }
        }

        Ok(Self {
            policy,
            index,
            active_lock_source,
            registry_urls_eq,
            path_by_dir,
            patched_paths,
            patched_registry,
            patch_specs_path_dirs,
            crate_indices: BTreeMap::new(),
            registry_vers: BTreeMap::new(),
            pkgs: BTreeMap::new(),
            sels: BTreeMap::new(),
            links_index: BTreeMap::new(),
            expanded: BTreeSet::new(),
            single_rules: Vec::new(),
            multi_rules: BTreeMap::new(),
            nogoods: Vec::new(),
            unit_bans: BTreeSet::new(),
            reasons: vec![ReasonEntry::Root],
            trail: Vec::new(),
            true_atoms: Vec::new(),
            atom_trail_pos: BTreeMap::new(),
            level_checkpoints: Vec::new(),
            current_level: 0,
            steps: 0,
            last_conflict_summary: String::new(),
        })
    }

    fn root_reason(&self) -> ReasonId {
        ReasonId(0)
    }

    fn intern_atoms_reason(&mut self, atoms: Vec<Atom>) -> ReasonId {
        if atoms.is_empty() {
            return self.root_reason();
        }
        let id = ReasonId(self.reasons.len());
        self.reasons.push(ReasonEntry::Atoms(atoms));
        id
    }

    fn intern_union_reason(&mut self, ids: Vec<ReasonId>) -> ReasonId {
        let non_root: Vec<ReasonId> = ids.into_iter().filter(|id| id.0 != 0).collect();
        if non_root.is_empty() {
            return self.root_reason();
        }
        if non_root.len() == 1 {
            return non_root[0];
        }
        let id = ReasonId(self.reasons.len());
        self.reasons.push(ReasonEntry::Union(non_root));
        id
    }

    fn expand_reason_atoms(&self, id: ReasonId, out: &mut BTreeSet<Atom>) {
        let mut stack = vec![id];
        let mut seen = BTreeSet::new();
        while let Some(cur) = stack.pop() {
            if cur.0 == 0 || !seen.insert(cur) {
                continue;
            }
            if let Some(entry) = self.reasons.get(cur.0) {
                match entry {
                    ReasonEntry::Root => {}
                    ReasonEntry::Atoms(atoms) => {
                        for atom in atoms {
                            out.insert(atom.clone());
                        }
                    }
                    ReasonEntry::Union(children) => {
                        for &c in children {
                            stack.push(c);
                        }
                    }
                }
            }
        }
    }

    fn pkg_ver(&self, key: &PkgKey, idx: usize) -> &SolverPkgVer {
        match &key.source {
            PkgSource::Path(dir) => &self.path_by_dir[dir].1,
            PkgSource::Registry => &self.registry_vers[&(key.name.clone(), idx)],
        }
    }

    fn prefetch_missing(&mut self, names: &[String]) -> Result<()> {
        let missing: Vec<String> = names
            .iter()
            .filter(|n| !self.crate_indices.contains_key(*n))
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        for chunk in missing.chunks(MAX_INDEX_PREFETCH_BATCH) {
            self.index.prefetch(chunk)?;
        }
        for name in missing {
            self.ensure_crate_loaded(&name)?;
        }
        Ok(())
    }

    fn ensure_crate_loaded(&mut self, name: &str) -> Result<()> {
        if self.crate_indices.contains_key(name) {
            return Ok(());
        }
        let mut slice = self.index.versions(name)?.to_vec();
        slice.retain(|ver| {
            let deps = ver.deps.iter().map(|d| (d.name.as_str(), d.optional));
            has_valid_features(&ver.features, deps)
        });
        for (idx, ver) in slice.iter().enumerate() {
            let deps = ver
                .deps
                .iter()
                .filter(|d| d.kind != DepKind::Dev)
                .map(|d| SolverDep {
                    name: d.name.clone(),
                    package: d.package.clone(),
                    req: d.req.clone(),
                    path: None,
                    features: d.features.clone(),
                    optional: d.optional,
                    default_features: d.default_features,
                    registry: d.registry.clone(),
                    is_dev: false,
                })
                .collect();
            self.registry_vers.insert(
                (name.to_string(), idx),
                SolverPkgVer {
                    name: ver.name.clone(),
                    vers: ver.vers.clone(),
                    source: PkgSource::Registry,
                    checksum: Some(ver.cksum.clone()),
                    deps,
                    features: ver.features.clone(),
                    links: ver.links.clone(),
                    is_workspace_member: false,
                },
            );
        }
        self.crate_indices.insert(name.to_string(), slice);
        Ok(())
    }

    fn ensure_registry_pkg(&mut self, name: &str, bucket: CompatBucket) -> Result<PkgKey> {
        self.ensure_crate_loaded(name)?;
        let key = PkgKey {
            name: name.to_string(),
            source: PkgSource::Registry,
            bucket,
        };
        if self.pkgs.contains_key(&key) {
            return Ok(key);
        }
        let slice = &self.crate_indices[name];
        let mut initial_versions = BTreeSet::new();
        let mut links_to_register: Vec<(String, usize)> = Vec::new();
        for (idx, ver) in slice.iter().enumerate() {
            if CompatBucket::from_version(&ver.vers) != bucket {
                continue;
            }
            if !self.policy.version_permitted(name, ver) {
                continue;
            }
            if self.unit_bans.contains(&Atom::Pkg(key.clone(), idx)) {
                continue;
            }
            initial_versions.insert(idx);
            if let Some(link) = &ver.links {
                links_to_register.push((link.clone(), idx));
            }
        }
        self.pkgs.insert(
            key.clone(),
            PkgState {
                allow_absent: true,
                allow_absent_reason: None,
                versions: initial_versions.clone(),
                all_versions: initial_versions,
                pruned_reasons: BTreeMap::new(),
                assigned: None,
                assigned_level: 0,
                assigned_reason: None,
            },
        );
        for (link, idx) in links_to_register {
            self.links_index
                .entry(link)
                .or_default()
                .insert((key.clone(), idx));
        }
        Ok(key)
    }

    fn is_active_registry(&self, reg_url: &str) -> bool {
        let trimmed = reg_url.trim().trim_end_matches('/');
        if self
            .registry_urls_eq
            .iter()
            .any(|u| u.trim_end_matches('/') == trimmed)
        {
            return true;
        }
        if let LockSource::Sparse { url, .. } = &self.active_lock_source
            && let (Some(a), Some(b)) = (
                normalize_loopback_registry_url(url),
                normalize_loopback_registry_url(reg_url),
            )
        {
            return a == b;
        }
        false
    }

    fn set_pkg_allow_absent_false(
        &mut self,
        key: &PkgKey,
        reason: ReasonId,
    ) -> std::result::Result<(), Conflict> {
        let state = self.pkgs.get_mut(key).expect("pkg exists");
        if !state.allow_absent {
            return Ok(());
        }
        if self.current_level > 0 {
            self.trail.push(TrailOp::PkgAllowAbsent {
                key: key.clone(),
                prev_allow: true,
                prev_reason: state.allow_absent_reason,
            });
        }
        state.allow_absent = false;
        state.allow_absent_reason = Some(reason);
        if state.versions.is_empty() {
            let reason_ids: Vec<ReasonId> = state
                .all_versions
                .iter()
                .filter_map(|v| state.pruned_reasons.get(v).copied())
                .collect();
            let mut atoms = BTreeSet::new();
            self.expand_reason_atoms(reason, &mut atoms);
            for rid in reason_ids {
                self.expand_reason_atoms(rid, &mut atoms);
            }
            return Err(Conflict {
                atoms,
                summary: format!("no matching versions remain for `{}`", key.name),
            });
        }
        Ok(())
    }

    fn prune_pkg_ver(
        &mut self,
        key: &PkgKey,
        ver: usize,
        reason: ReasonId,
        summary_hint: &str,
    ) -> std::result::Result<(), Conflict> {
        let state = self.pkgs.get_mut(key).expect("pkg exists");
        if !state.versions.contains(&ver) {
            return Ok(());
        }
        if state.assigned == Some(ver) {
            let mut atoms = BTreeSet::new();
            atoms.insert(Atom::Pkg(key.clone(), ver));
            self.expand_reason_atoms(reason, &mut atoms);
            return Err(Conflict {
                atoms,
                summary: summary_hint.to_string(),
            });
        }
        if self.current_level > 0 {
            self.trail.push(TrailOp::PkgPrune {
                key: key.clone(),
                ver,
            });
        } else if reason.0 == 0 {
            self.unit_bans.insert(Atom::Pkg(key.clone(), ver));
        }
        state.versions.remove(&ver);
        state.pruned_reasons.insert(ver, reason);
        if state.versions.is_empty() && !state.allow_absent {
            let allow_absent_reason = state.allow_absent_reason;
            let rids: Vec<ReasonId> = state
                .all_versions
                .iter()
                .filter_map(|v| state.pruned_reasons.get(v).copied())
                .collect();
            let mut atoms = BTreeSet::new();
            if let Some(ar) = allow_absent_reason {
                self.expand_reason_atoms(ar, &mut atoms);
            }
            for rid in rids {
                self.expand_reason_atoms(rid, &mut atoms);
            }
            return Err(Conflict {
                atoms,
                summary: summary_hint.to_string(),
            });
        }
        Ok(())
    }

    fn assign_pkg_ver(
        &mut self,
        key: &PkgKey,
        ver: usize,
        reason: ReasonId,
    ) -> std::result::Result<(), Conflict> {
        let state = self.pkgs.get(key).expect("pkg exists");
        if state.assigned == Some(ver) {
            return Ok(());
        }
        if !state.versions.contains(&ver) {
            let mut atoms = BTreeSet::new();
            if let Some(pr) = state.pruned_reasons.get(&ver).copied() {
                self.expand_reason_atoms(pr, &mut atoms);
            }
            self.expand_reason_atoms(reason, &mut atoms);
            return Err(Conflict {
                atoms,
                summary: format!("conflict selecting `{}`", key.name),
            });
        }
        let others: Vec<usize> = state
            .versions
            .iter()
            .copied()
            .filter(|&w| w != ver)
            .collect();
        for w in others {
            self.prune_pkg_ver(key, w, reason, "conflict narrowing package")?;
        }
        let state = self.pkgs.get_mut(key).expect("pkg exists");
        if self.current_level > 0 {
            self.trail.push(TrailOp::PkgAssign { key: key.clone() });
        }
        state.assigned = Some(ver);
        state.assigned_level = self.current_level;
        state.assigned_reason = Some(reason);
        let atom = Atom::Pkg(key.clone(), ver);
        let pos = self.true_atoms.len();
        self.true_atoms.push((atom.clone(), self.current_level));
        self.atom_trail_pos.insert(atom, pos);
        Ok(())
    }

    fn set_sel_allow_absent_false(
        &mut self,
        key: &SelKey,
        reason: ReasonId,
    ) -> std::result::Result<(), Conflict> {
        let state = self.sels.get_mut(key).expect("sel exists");
        if !state.allow_absent {
            return Ok(());
        }
        if self.current_level > 0 {
            self.trail.push(TrailOp::SelAllowAbsent {
                key: key.clone(),
                prev_allow: true,
                prev_reason: state.allow_absent_reason,
            });
        }
        state.allow_absent = false;
        state.allow_absent_reason = Some(reason);
        if state.buckets.is_empty() {
            let rids: Vec<ReasonId> = state
                .all_buckets
                .iter()
                .filter_map(|b| state.pruned_reasons.get(b).copied())
                .collect();
            let mut atoms = BTreeSet::new();
            self.expand_reason_atoms(reason, &mut atoms);
            for rid in rids {
                self.expand_reason_atoms(rid, &mut atoms);
            }
            return Err(Conflict {
                atoms,
                summary: format!(
                    "no compatibility bucket satisfies dependency from `{}`",
                    key.parent.name
                ),
            });
        }
        Ok(())
    }

    fn prune_sel_bucket(
        &mut self,
        key: &SelKey,
        bucket: CompatBucket,
        reason: ReasonId,
        summary_hint: &str,
    ) -> std::result::Result<(), Conflict> {
        let state = self.sels.get_mut(key).expect("sel exists");
        if !state.buckets.contains(&bucket) {
            return Ok(());
        }
        if state.assigned == Some(bucket) {
            let mut atoms = BTreeSet::new();
            atoms.insert(Atom::Sel(key.clone(), bucket));
            self.expand_reason_atoms(reason, &mut atoms);
            return Err(Conflict {
                atoms,
                summary: summary_hint.to_string(),
            });
        }
        if self.current_level > 0 {
            self.trail.push(TrailOp::SelPrune {
                key: key.clone(),
                bucket,
            });
        } else if reason.0 == 0 {
            self.unit_bans.insert(Atom::Sel(key.clone(), bucket));
        }
        state.buckets.remove(&bucket);
        state.pruned_reasons.insert(bucket, reason);
        if state.buckets.is_empty() && !state.allow_absent {
            let allow_absent_reason = state.allow_absent_reason;
            let rids: Vec<ReasonId> = state
                .all_buckets
                .iter()
                .filter_map(|b| state.pruned_reasons.get(b).copied())
                .collect();
            let mut atoms = BTreeSet::new();
            if let Some(ar) = allow_absent_reason {
                self.expand_reason_atoms(ar, &mut atoms);
            }
            for rid in rids {
                self.expand_reason_atoms(rid, &mut atoms);
            }
            return Err(Conflict {
                atoms,
                summary: summary_hint.to_string(),
            });
        }
        Ok(())
    }

    fn assign_sel_bucket(
        &mut self,
        key: &SelKey,
        bucket: CompatBucket,
        reason: ReasonId,
    ) -> std::result::Result<(), Conflict> {
        let state = self.sels.get(key).expect("sel exists");
        if state.assigned == Some(bucket) {
            return Ok(());
        }
        if !state.buckets.contains(&bucket) {
            let mut atoms = BTreeSet::new();
            if let Some(pr) = state.pruned_reasons.get(&bucket).copied() {
                self.expand_reason_atoms(pr, &mut atoms);
            }
            self.expand_reason_atoms(reason, &mut atoms);
            return Err(Conflict {
                atoms,
                summary: format!(
                    "conflict selecting compatibility bucket for `{}`",
                    key.parent.name
                ),
            });
        }
        let others: Vec<CompatBucket> = state
            .buckets
            .iter()
            .copied()
            .filter(|&b| b != bucket)
            .collect();
        for b in others {
            self.prune_sel_bucket(key, b, reason, "conflict narrowing selector")?;
        }
        let state = self.sels.get_mut(key).expect("sel exists");
        if self.current_level > 0 {
            self.trail.push(TrailOp::SelAssign { key: key.clone() });
        }
        state.assigned = Some(bucket);
        state.assigned_level = self.current_level;
        state.assigned_reason = Some(reason);
        let atom = Atom::Sel(key.clone(), bucket);
        let pos = self.true_atoms.len();
        self.true_atoms.push((atom.clone(), self.current_level));
        self.atom_trail_pos.insert(atom, pos);
        Ok(())
    }

    fn push_decision(&mut self, atom: Atom) -> std::result::Result<(), Conflict> {
        self.current_level += 1;
        self.level_checkpoints
            .push((self.trail.len(), self.true_atoms.len(), self.reasons.len()));
        let rid = self.intern_atoms_reason(vec![atom.clone()]);
        match &atom {
            Atom::Pkg(k, v) => {
                // Note: assign_pkg_ver pushes atom to true_atoms, and other versions get reason {atom}.
                // Wait: for the decision atom itself, its assigned_reason is Decision (empty further expansion),
                // while pruned other versions get reason `{atom}`? Actually, if `atom` is the decision,
                // its trail_pos is the minimum at current_level, so 1-UIP never expands the decision atom!
                self.assign_pkg_ver(k, *v, rid)?;
            }
            Atom::Sel(k, b) => {
                self.assign_sel_bucket(k, *b, rid)?;
            }
        }
        Ok(())
    }

    fn backtrack_to(&mut self, target_level: u32) {
        while self.current_level > target_level {
            let (trail_len, true_len, reasons_len) =
                self.level_checkpoints.pop().expect("checkpoint");
            while self.trail.len() > trail_len {
                match self.trail.pop().expect("trail") {
                    TrailOp::PkgAllowAbsent {
                        key,
                        prev_allow,
                        prev_reason,
                    } => {
                        let st = self.pkgs.get_mut(&key).expect("pkg");
                        st.allow_absent = prev_allow;
                        st.allow_absent_reason = prev_reason;
                    }
                    TrailOp::PkgPrune { key, ver } => {
                        let st = self.pkgs.get_mut(&key).expect("pkg");
                        st.versions.insert(ver);
                        st.pruned_reasons.remove(&ver);
                    }
                    TrailOp::PkgAssign { key } => {
                        let st = self.pkgs.get_mut(&key).expect("pkg");
                        st.assigned = None;
                        st.assigned_level = 0;
                        st.assigned_reason = None;
                    }
                    TrailOp::SelAllowAbsent {
                        key,
                        prev_allow,
                        prev_reason,
                    } => {
                        let st = self.sels.get_mut(&key).expect("sel");
                        st.allow_absent = prev_allow;
                        st.allow_absent_reason = prev_reason;
                    }
                    TrailOp::SelPrune { key, bucket } => {
                        let st = self.sels.get_mut(&key).expect("sel");
                        st.buckets.insert(bucket);
                        st.pruned_reasons.remove(&bucket);
                    }
                    TrailOp::SelAssign { key } => {
                        let st = self.sels.get_mut(&key).expect("sel");
                        st.assigned = None;
                        st.assigned_level = 0;
                        st.assigned_reason = None;
                    }
                }
            }
            while self.true_atoms.len() > true_len {
                let (atom, _) = self.true_atoms.pop().expect("true_atom");
                self.atom_trail_pos.remove(&atom);
            }
            self.reasons.truncate(reasons_len);
            self.current_level -= 1;
        }
    }

    fn atom_reason_atoms(&self, atom: &Atom) -> BTreeSet<Atom> {
        let mut out = BTreeSet::new();
        match atom {
            Atom::Pkg(k, v) => {
                let st = &self.pkgs[k];
                if let Some(ar) = st.allow_absent_reason {
                    self.expand_reason_atoms(ar, &mut out);
                }
                for w in &st.all_versions {
                    if w != v
                        && let Some(pr) = st.pruned_reasons.get(w).copied()
                    {
                        self.expand_reason_atoms(pr, &mut out);
                    }
                }
                if let Some(ar) = st.assigned_reason {
                    self.expand_reason_atoms(ar, &mut out);
                }
            }
            Atom::Sel(k, b) => {
                let st = &self.sels[k];
                if let Some(ar) = st.allow_absent_reason {
                    self.expand_reason_atoms(ar, &mut out);
                }
                for ob in &st.all_buckets {
                    if ob != b
                        && let Some(pr) = st.pruned_reasons.get(ob).copied()
                    {
                        self.expand_reason_atoms(pr, &mut out);
                    }
                }
                if let Some(ar) = st.assigned_reason {
                    self.expand_reason_atoms(ar, &mut out);
                }
            }
        }
        out.remove(atom);
        out
    }

    fn atom_level(&self, atom: &Atom) -> u32 {
        match atom {
            Atom::Pkg(k, _) => self.pkgs[k].assigned_level,
            Atom::Sel(k, _) => self.sels[k].assigned_level,
        }
    }

    /// Resolve a conflict via 1-UIP, learn a nogood, backjump, and prune the UIP atom.
    fn resolve_conflict(&mut self, conflict: Conflict) -> Result<()> {
        if self.current_level == 0 || conflict.atoms.is_empty() {
            self.last_conflict_summary = conflict.summary;
            return Err(Error::operational(
                "lock.unresolvable",
                self.last_conflict_summary.clone(),
            ));
        }

        let mut clause: BTreeSet<Atom> = conflict
            .atoms
            .into_iter()
            .filter(|a| self.atom_level(a) > 0)
            .collect();
        if clause.is_empty() {
            self.last_conflict_summary = conflict.summary;
            return Err(Error::operational(
                "lock.unresolvable",
                self.last_conflict_summary.clone(),
            ));
        }

        loop {
            let max_lvl = clause.iter().map(|a| self.atom_level(a)).max().unwrap_or(0);
            if max_lvl == 0 {
                self.last_conflict_summary = conflict.summary;
                return Err(Error::operational(
                    "lock.unresolvable",
                    self.last_conflict_summary.clone(),
                ));
            }
            let at_max: Vec<Atom> = clause
                .iter()
                .filter(|a| self.atom_level(a) == max_lvl)
                .cloned()
                .collect();
            if at_max.len() <= 1 {
                break;
            }
            // Pick highest trail_pos atom at max_lvl (guaranteed not to be the decision atom).
            let pivot = at_max
                .into_iter()
                .max_by_key(|a| self.atom_trail_pos.get(a).copied().unwrap_or(0))
                .expect("at least 2 atoms");
            clause.remove(&pivot);
            let reason_atoms = self.atom_reason_atoms(&pivot);
            for ra in reason_atoms {
                if self.atom_level(&ra) > 0 {
                    clause.insert(ra);
                }
            }
        }

        if clause.is_empty() {
            self.last_conflict_summary = conflict.summary;
            return Err(Error::operational(
                "lock.unresolvable",
                self.last_conflict_summary.clone(),
            ));
        }

        let levels: Vec<u32> = clause.iter().map(|a| self.atom_level(a)).collect();
        let max_lvl = *levels.iter().max().expect("non-empty");
        let backjump_lvl = levels
            .iter()
            .copied()
            .filter(|&l| l < max_lvl)
            .max()
            .unwrap_or(0);
        let uip_atom = clause
            .iter()
            .find(|a| self.atom_level(a) == max_lvl)
            .cloned()
            .expect("uip atom");

        let nogood_atoms: Vec<Atom> = clause.iter().cloned().collect();
        self.nogoods.push(Nogood {
            atoms: nogood_atoms.clone(),
            reason_desc: conflict.summary.clone(),
        });

        self.backtrack_to(backjump_lvl);

        // Unit-propagate the UIP exclusion at backjump_lvl.
        let other_atoms: Vec<Atom> = nogood_atoms
            .into_iter()
            .filter(|a| a != &uip_atom)
            .collect();
        let rid = self.intern_atoms_reason(other_atoms);
        if let Err(next_conflict) = match &uip_atom {
            Atom::Pkg(k, v) => self.prune_pkg_ver(k, *v, rid, &conflict.summary),
            Atom::Sel(k, b) => self.prune_sel_bucket(k, *b, rid, &conflict.summary),
        } {
            return self.resolve_conflict(next_conflict);
        }
        Ok(())
    }

    fn expand_assigned_pkg(
        &mut self,
        key: &PkgKey,
        ver_idx: usize,
    ) -> Result<std::result::Result<(), Conflict>> {
        if !self.expanded.insert((key.clone(), ver_idx)) {
            return Ok(Ok(()));
        }
        let spv = self.pkg_ver(key, ver_idx).clone();
        // Prefetch any uncached registry dependency crates in one bounded wave.
        let needed_crates: Vec<String> = spv
            .deps
            .iter()
            .filter(|d| {
                d.path.is_none() && !d.optional && self.matching_path_patch(key, d).is_none()
            })
            .map(|d| d.package.clone())
            .collect();
        self.prefetch_missing(&needed_crates)?;

        for (dep_idx, dep) in spv.deps.iter().enumerate() {
            // Only features can activate it: `require_optional_edges`.
            if dep.optional {
                continue;
            }
            if let Some((child_key, _)) = self.matching_path_patch(key, dep) {
                self.single_rules.push(SingleEdgeRule {
                    parent: key.clone(),
                    parent_ver: ver_idx,
                    child: child_key,
                    valid_set: BTreeSet::from([0]),
                    desc: format!("`{} {}` requires `{}`", spv.name, spv.vers, dep.package),
                });
                continue;
            }
            if let Some(dep_path) = &dep.path {
                let Some((child_key, child_ver)) = self.path_by_dir.get(dep_path).cloned() else {
                    let msg = format!(
                        "path dependency `{}` of `{} {}` is missing from path closure",
                        dep.package, spv.name, spv.vers
                    );
                    let rid = self.root_reason();
                    if let Err(c) = self.prune_pkg_ver(key, ver_idx, rid, &msg) {
                        return Ok(Err(c));
                    }
                    continue;
                };
                if !dep.req.matches(&child_ver.vers)
                    || !direct_features_exist(&child_ver.features, &dep.features)
                {
                    let msg = format!(
                        "`{} {}` requires `{} {}` which is incompatible with path package `{} {}`",
                        spv.name, spv.vers, dep.package, dep.req, child_ver.name, child_ver.vers
                    );
                    let rid = self.root_reason();
                    if let Err(c) = self.prune_pkg_ver(key, ver_idx, rid, &msg) {
                        return Ok(Err(c));
                    }
                    continue;
                }
                self.single_rules.push(SingleEdgeRule {
                    parent: key.clone(),
                    parent_ver: ver_idx,
                    child: child_key,
                    valid_set: BTreeSet::from([0]),
                    desc: format!("`{} {}` requires `{}`", spv.name, spv.vers, dep.package),
                });
                continue;
            }

            let bucket_matches = self.dep_buckets(dep);
            if bucket_matches.is_empty() {
                let msg = format!(
                    "`{} {}` requires `{} {}` (no matching non-yanked versions)",
                    spv.name, spv.vers, dep.package, dep.req
                );
                let rid = self.root_reason();
                if let Err(c) = self.prune_pkg_ver(key, ver_idx, rid, &msg) {
                    return Ok(Err(c));
                }
                continue;
            }

            if bucket_matches.len() == 1 {
                let (bucket, valid_set) = bucket_matches.into_iter().next().expect("1 bucket");
                let child_key = self.ensure_registry_pkg(&dep.package, bucket)?;
                self.single_rules.push(SingleEdgeRule {
                    parent: key.clone(),
                    parent_ver: ver_idx,
                    child: child_key,
                    valid_set,
                    desc: format!(
                        "`{} {}` requires `{} {}`",
                        spv.name, spv.vers, dep.package, dep.req
                    ),
                });
            } else {
                self.add_selector(key, ver_idx, dep_idx, bucket_matches)?;
            }
        }
        Ok(Ok(()))
    }

    /// Versions that satisfy a registry dependency, by compatibility bucket.
    fn matching_path_patch(
        &self,
        parent: &PkgKey,
        dep: &SolverDep,
    ) -> Option<(PkgKey, SolverPkgVer)> {
        if dep.path.is_some() {
            return None;
        }
        if let Some(reg) = &dep.registry
            && reg != "crates-io"
            && !self.is_active_registry(reg)
        {
            return None;
        }
        let dirs = self.patched_paths.get(&dep.package)?;
        dirs.iter()
            .filter_map(|dir| self.path_by_dir.get(dir))
            .filter(|(pkg_key, spv)| {
                pkg_key != parent
                    && dep.req.matches(&spv.vers)
                    && direct_features_exist(&spv.features, &dep.features)
            })
            .max_by(|(_, a), (_, b)| a.vers.cmp(&b.vers))
            .cloned()
    }

    fn dep_buckets(&self, dep: &SolverDep) -> BTreeMap<CompatBucket, BTreeSet<usize>> {
        let mut buckets: BTreeMap<CompatBucket, BTreeSet<usize>> = BTreeMap::new();
        let slice = self.crate_indices.get(&dep.package);
        for (idx, ver) in slice.into_iter().flatten().enumerate() {
            if self.policy.version_permitted(&dep.package, ver)
                && dep.req.matches(&ver.vers)
                && direct_features_exist(&ver.features, &dep.features)
            {
                let bucket = CompatBucket::from_version(&ver.vers);
                buckets.entry(bucket).or_default().insert(idx);
            }
        }
        if let Some(reqs) = self.patched_registry.get(&dep.package) {
            let mut patched = buckets.clone();
            let slice = slice.map(Vec::as_slice).unwrap_or(&[]);
            patched.retain(|_, versions| {
                versions.retain(|idx| reqs.iter().any(|req| req.matches(&slice[*idx].vers)));
                !versions.is_empty()
            });
            if !patched.is_empty() {
                buckets = patched;
            }
        }
        if self.policy.pin_locked {
            let mut pinned = buckets.clone();
            pinned.retain(|bucket, versions| {
                let locked = self.policy.locked(&dep.package, *bucket);
                let slice = &self.crate_indices[&dep.package];
                versions.retain(|idx| locked.is_some_and(|set| set.contains(&slice[*idx].vers)));
                !versions.is_empty()
            });
            if !pinned.is_empty() {
                return pinned;
            }
        }
        buckets
    }

    /// Let the solver choose between the buckets of one dependency.
    fn add_selector(
        &mut self,
        parent: &PkgKey,
        parent_ver: usize,
        dep_idx: usize,
        bucket_matches: BTreeMap<CompatBucket, BTreeSet<usize>>,
    ) -> Result<SelKey> {
        let sel_key = SelKey {
            parent: parent.clone(),
            parent_ver,
            dep_idx,
        };
        if self.sels.contains_key(&sel_key) {
            return Ok(sel_key);
        }
        let spv = self.pkg_ver(parent, parent_ver);
        let dep = spv.deps[dep_idx].clone();
        let desc = format!(
            "`{} {}` requires `{} {}`",
            spv.name, spv.vers, dep.package, dep.req
        );
        let bucket_order = self.policy.rank_buckets(
            &dep.package,
            &self.crate_indices[&dep.package],
            &bucket_matches,
        );
        let all_buckets: BTreeSet<CompatBucket> = bucket_matches.keys().copied().collect();
        let mut child_buckets = BTreeMap::new();
        for (bucket, valid_set) in bucket_matches {
            let child_key = self.ensure_registry_pkg(&dep.package, bucket)?;
            child_buckets.insert(bucket, (child_key, valid_set));
        }
        let sel_buckets: BTreeSet<CompatBucket> = all_buckets
            .iter()
            .copied()
            .filter(|b| !self.unit_bans.contains(&Atom::Sel(sel_key.clone(), *b)))
            .collect();
        self.sels.insert(
            sel_key.clone(),
            SelState {
                allow_absent: true,
                allow_absent_reason: None,
                buckets: sel_buckets,
                all_buckets,
                bucket_order,
                pruned_reasons: BTreeMap::new(),
                assigned: None,
                assigned_level: 0,
                assigned_reason: None,
            },
        );
        self.multi_rules.insert(
            sel_key.clone(),
            MultiEdgeRule {
                optional: dep.optional,
                buckets: child_buckets,
                desc,
            },
        );
        Ok(sel_key)
    }

    /// Require the crates behind the active optional dependencies. Returns
    /// whether that changed anything.
    fn require_optional_edges(
        &mut self,
        edges: &OptionalEdges,
    ) -> Result<std::result::Result<bool, Conflict>> {
        let needed_crates: Vec<String> = edges
            .keys()
            .filter_map(|(parent, ver, dep_idx)| {
                let d = &self.pkg_ver(parent, *ver).deps[*dep_idx];
                (d.path.is_none() && self.matching_path_patch(parent, d).is_none())
                    .then(|| d.package.clone())
            })
            .collect();
        self.prefetch_missing(&needed_crates)?;

        let mut changed = false;
        for ((parent, ver, dep_idx), causal) in edges {
            let spv = self.pkg_ver(parent, *ver);
            let dep = spv.deps[*dep_idx].clone();
            let desc = format!(
                "`{} {}` requires `{} {}`",
                spv.name, spv.vers, dep.package, dep.req
            );
            let unusable = Conflict {
                atoms: causal.clone(),
                summary: format!("{desc} (no matching version)"),
            };
            let rid = self.intern_atoms_reason(causal.iter().cloned().collect());
            let (child, valid_set) = if let Some(dir) = &dep.path {
                match self.path_by_dir.get(dir) {
                    Some((child, spv))
                        if dep.req.matches(&spv.vers)
                            && direct_features_exist(&spv.features, &dep.features) =>
                    {
                        (child.clone(), BTreeSet::from([0]))
                    }
                    _ => return Ok(Err(unusable)),
                }
            } else if let Some((child, _)) = self.matching_path_patch(parent, &dep) {
                (child, BTreeSet::from([0]))
            } else {
                let mut bucket_matches = self.dep_buckets(&dep);
                if bucket_matches.len() > 1 {
                    let sel_key = self.add_selector(parent, *ver, *dep_idx, bucket_matches)?;
                    changed |= self.sels[&sel_key].allow_absent;
                    if let Err(c) = self.set_sel_allow_absent_false(&sel_key, rid) {
                        return Ok(Err(c));
                    }
                    continue;
                }
                let Some((bucket, valid_set)) = bucket_matches.pop_first() else {
                    return Ok(Err(unusable));
                };
                let child = self.ensure_registry_pkg(&dep.package, bucket)?;
                (child, valid_set)
            };
            changed |= self.pkgs[&child].allow_absent;
            if let Err(c) = self.set_pkg_allow_absent_false(&child, rid) {
                return Ok(Err(c));
            }
            let to_prune: Vec<usize> = self.pkgs[&child]
                .versions
                .difference(&valid_set)
                .copied()
                .collect();
            for v in to_prune {
                if let Err(c) = self.prune_pkg_ver(&child, v, rid, &desc) {
                    return Ok(Err(c));
                }
                changed = true;
            }
        }
        Ok(Ok(changed))
    }

    fn propagate(&mut self) -> Result<std::result::Result<(), Conflict>> {
        loop {
            self.steps += 1;
            if self.steps > MAX_SOLVER_STEPS {
                return Err(Error::operational(
                    "lock.solver_limit",
                    format!(
                        "dependency resolution exceeded {MAX_SOLVER_STEPS} solver steps; narrow -p scope or rerun with --via cargo"
                    ),
                ));
            }
            let mut changed = false;

            // 1. Assign any required (`!allow_absent`) singleton PkgKey / SelKey.
            let singleton_pkgs: Vec<(PkgKey, usize)> = self
                .pkgs
                .iter()
                .filter_map(|(k, st)| {
                    if !st.allow_absent && st.assigned.is_none() && st.versions.len() == 1 {
                        st.versions.iter().next().copied().map(|v| (k.clone(), v))
                    } else {
                        None
                    }
                })
                .collect();
            for (k, v) in singleton_pkgs {
                let rid = self.build_pkg_singleton_reason(&k, v);
                if let Err(c) = self.assign_pkg_ver(&k, v, rid) {
                    return Ok(Err(c));
                }
                changed = true;
            }

            let singleton_sels: Vec<(SelKey, CompatBucket)> = self
                .sels
                .iter()
                .filter_map(|(k, st)| {
                    if !st.allow_absent && st.assigned.is_none() && st.buckets.len() == 1 {
                        st.buckets.iter().next().copied().map(|b| (k.clone(), b))
                    } else {
                        None
                    }
                })
                .collect();
            for (k, b) in singleton_sels {
                let rid = self.build_sel_singleton_reason(&k, b);
                if let Err(c) = self.assign_sel_bucket(&k, b, rid) {
                    return Ok(Err(c));
                }
                changed = true;
            }

            // 2. Expand newly assigned PkgKeys.
            let to_expand: Vec<(PkgKey, usize)> = self
                .pkgs
                .iter()
                .filter_map(|(k, st)| {
                    st.assigned
                        .filter(|&v| !self.expanded.contains(&(k.clone(), v)))
                        .map(|v| (k.clone(), v))
                })
                .collect();
            for (k, v) in to_expand {
                match self.expand_assigned_pkg(&k, v)? {
                    Ok(()) => changed = true,
                    Err(c) => return Ok(Err(c)),
                }
            }

            // 3. Enforce SingleEdgeRules (forward & reverse).
            for rule_idx in 0..self.single_rules.len() {
                let rule = self.single_rules[rule_idx].clone();
                let parent_st = &self.pkgs[&rule.parent];
                if parent_st.assigned == Some(rule.parent_ver) {
                    let parent_atom = Atom::Pkg(rule.parent.clone(), rule.parent_ver);
                    let rid = self.intern_atoms_reason(vec![parent_atom]);
                    let was_allowed = self.pkgs[&rule.child].allow_absent;
                    if let Err(c) = self.set_pkg_allow_absent_false(&rule.child, rid) {
                        return Ok(Err(c));
                    }
                    if was_allowed {
                        changed = true;
                    }
                    let to_prune: Vec<usize> = self.pkgs[&rule.child]
                        .versions
                        .iter()
                        .copied()
                        .filter(|v| !rule.valid_set.contains(v))
                        .collect();
                    for v in to_prune {
                        if let Err(c) = self.prune_pkg_ver(&rule.child, v, rid, &rule.desc) {
                            return Ok(Err(c));
                        }
                        changed = true;
                    }
                } else if parent_st.versions.contains(&rule.parent_ver) {
                    let child_st = &self.pkgs[&rule.child];
                    if child_st.versions.is_disjoint(&rule.valid_set) {
                        let rids: Vec<ReasonId> = rule
                            .valid_set
                            .iter()
                            .filter_map(|v| child_st.pruned_reasons.get(v).copied())
                            .collect();
                        let rid = self.intern_union_reason(rids);
                        if let Err(c) =
                            self.prune_pkg_ver(&rule.parent, rule.parent_ver, rid, &rule.desc)
                        {
                            return Ok(Err(c));
                        }
                        changed = true;
                    }
                }
            }

            // 4. Enforce MultiEdgeRules (forward & reverse).
            let sel_keys: Vec<SelKey> = self.multi_rules.keys().cloned().collect();
            for sel_key in sel_keys {
                let rule = self.multi_rules[&sel_key].clone();
                let parent_st = &self.pkgs[&sel_key.parent];
                if !rule.optional && parent_st.assigned == Some(sel_key.parent_ver) {
                    let parent_atom = Atom::Pkg(sel_key.parent.clone(), sel_key.parent_ver);
                    let rid = self.intern_atoms_reason(vec![parent_atom]);
                    let was_allowed = self.sels[&sel_key].allow_absent;
                    if let Err(c) = self.set_sel_allow_absent_false(&sel_key, rid) {
                        return Ok(Err(c));
                    }
                    if was_allowed {
                        changed = true;
                    }
                }
                let sel_assigned = self.sels[&sel_key].assigned;
                if let Some(chosen_b) = sel_assigned {
                    if let Some((child_key, valid_set)) = rule.buckets.get(&chosen_b) {
                        let sel_atom = Atom::Sel(sel_key.clone(), chosen_b);
                        let rid = self.intern_atoms_reason(vec![sel_atom]);
                        let was_allowed = self.pkgs[child_key].allow_absent;
                        if let Err(c) = self.set_pkg_allow_absent_false(child_key, rid) {
                            return Ok(Err(c));
                        }
                        if was_allowed {
                            changed = true;
                        }
                        let to_prune: Vec<usize> = self.pkgs[child_key]
                            .versions
                            .iter()
                            .copied()
                            .filter(|v| !valid_set.contains(v))
                            .collect();
                        for v in to_prune {
                            if let Err(c) = self.prune_pkg_ver(child_key, v, rid, &rule.desc) {
                                return Ok(Err(c));
                            }
                            changed = true;
                        }
                    }
                } else {
                    for (b, (child_key, valid_set)) in &rule.buckets {
                        if !self.sels[&sel_key].buckets.contains(b) {
                            continue;
                        }
                        let child_st = &self.pkgs[child_key];
                        if child_st.versions.is_disjoint(valid_set) {
                            let rids: Vec<ReasonId> = valid_set
                                .iter()
                                .filter_map(|v| child_st.pruned_reasons.get(v).copied())
                                .collect();
                            let rid = self.intern_union_reason(rids);
                            if let Err(c) = self.prune_sel_bucket(&sel_key, *b, rid, &rule.desc) {
                                return Ok(Err(c));
                            }
                            changed = true;
                        }
                    }
                    if !rule.optional
                        && self.sels[&sel_key].buckets.is_empty()
                        && self.pkgs[&sel_key.parent]
                            .versions
                            .contains(&sel_key.parent_ver)
                    {
                        let sel_st = &self.sels[&sel_key];
                        let rids: Vec<ReasonId> = sel_st
                            .all_buckets
                            .iter()
                            .filter_map(|b| sel_st.pruned_reasons.get(b).copied())
                            .collect();
                        let rid = self.intern_union_reason(rids);
                        if let Err(c) =
                            self.prune_pkg_ver(&sel_key.parent, sel_key.parent_ver, rid, &rule.desc)
                        {
                            return Ok(Err(c));
                        }
                        changed = true;
                    }
                }
            }

            // 5. Enforce `links` uniqueness.
            let link_groups: Vec<(String, Vec<(PkgKey, usize)>)> = self
                .links_index
                .iter()
                .map(|(l, set)| (l.clone(), set.iter().cloned().collect()))
                .collect();
            for (link_name, members) in link_groups {
                let active: Vec<(PkgKey, usize)> = members
                    .iter()
                    .filter(|(k, v)| self.pkgs.get(k).is_some_and(|st| st.assigned == Some(*v)))
                    .cloned()
                    .collect();
                if active.len() >= 2 {
                    let mut atoms = BTreeSet::new();
                    for (k, v) in active.iter().take(2) {
                        atoms.insert(Atom::Pkg(k.clone(), *v));
                    }
                    return Ok(Err(Conflict {
                        atoms,
                        summary: format!("multiple packages claim links = \"{link_name}\""),
                    }));
                }
                if let Some((act_k, act_v)) = active.first() {
                    let rid = self.intern_atoms_reason(vec![Atom::Pkg(act_k.clone(), *act_v)]);
                    for (other_k, other_v) in &members {
                        if other_k != act_k
                            && self
                                .pkgs
                                .get(other_k)
                                .is_some_and(|st| st.versions.contains(other_v))
                        {
                            if let Err(c) = self.prune_pkg_ver(
                                other_k,
                                *other_v,
                                rid,
                                &format!("multiple packages claim links = \"{link_name}\""),
                            ) {
                                return Ok(Err(c));
                            }
                            changed = true;
                        }
                    }
                }
            }

            // 6. Enforce learned nogoods.
            for ng_idx in 0..self.nogoods.len() {
                let ng = self.nogoods[ng_idx].clone();
                let mut satisfied = false;
                let mut unassigned = Vec::new();
                let mut true_atoms = Vec::new();
                for atom in &ng.atoms {
                    if self.is_atom_false(atom) {
                        satisfied = true;
                        break;
                    } else if self.is_atom_true(atom) {
                        true_atoms.push(atom.clone());
                    } else {
                        unassigned.push(atom.clone());
                    }
                }
                if satisfied {
                    continue;
                }
                if unassigned.is_empty() {
                    return Ok(Err(Conflict {
                        atoms: true_atoms.into_iter().collect(),
                        summary: ng.reason_desc,
                    }));
                }
                if unassigned.len() == 1 {
                    let target = &unassigned[0];
                    let rid = self.intern_atoms_reason(true_atoms);
                    if let Err(c) = match target {
                        Atom::Pkg(k, v) => self.prune_pkg_ver(k, *v, rid, &ng.reason_desc),
                        Atom::Sel(k, b) => self.prune_sel_bucket(k, *b, rid, &ng.reason_desc),
                    } {
                        return Ok(Err(c));
                    }
                    changed = true;
                }
            }

            if !changed {
                return Ok(Ok(()));
            }
        }
    }

    fn build_pkg_singleton_reason(&mut self, key: &PkgKey, keep: usize) -> ReasonId {
        let st = &self.pkgs[key];
        let mut ids = Vec::new();
        if let Some(ar) = st.allow_absent_reason {
            ids.push(ar);
        }
        let prunes: Vec<ReasonId> = st
            .all_versions
            .iter()
            .filter(|&&w| w != keep)
            .filter_map(|w| st.pruned_reasons.get(w).copied())
            .collect();
        ids.extend(prunes);
        self.intern_union_reason(ids)
    }

    fn build_sel_singleton_reason(&mut self, key: &SelKey, keep: CompatBucket) -> ReasonId {
        let st = &self.sels[key];
        let mut ids = Vec::new();
        if let Some(ar) = st.allow_absent_reason {
            ids.push(ar);
        }
        let prunes: Vec<ReasonId> = st
            .all_buckets
            .iter()
            .filter(|&&b| b != keep)
            .filter_map(|b| st.pruned_reasons.get(b).copied())
            .collect();
        ids.extend(prunes);
        self.intern_union_reason(ids)
    }

    fn is_atom_true(&self, atom: &Atom) -> bool {
        match atom {
            Atom::Pkg(k, v) => self.pkgs.get(k).is_some_and(|st| st.assigned == Some(*v)),
            Atom::Sel(k, b) => self.sels.get(k).is_some_and(|st| st.assigned == Some(*b)),
        }
    }

    fn is_atom_false(&self, atom: &Atom) -> bool {
        match atom {
            Atom::Pkg(k, v) => self.pkgs.get(k).is_some_and(|st| {
                !st.versions.contains(v) || (st.assigned.is_some() && st.assigned != Some(*v))
            }),
            Atom::Sel(k, b) => self.sels.get(k).is_some_and(|st| {
                !st.buckets.contains(b) || (st.assigned.is_some() && st.assigned != Some(*b))
            }),
        }
    }

    /// The bucket that the same parent already uses for this crate through another
    /// entry, such as a dev-dependency. Cargo matches the entries of a lock by
    /// requirement, so it refuses a lock where two that overlap differ.
    fn sibling_bucket(&self, sel_key: &SelKey) -> Option<CompatBucket> {
        let SelKey {
            parent,
            parent_ver,
            dep_idx,
        } = sel_key;
        let spv = self.pkg_ver(parent, *parent_ver);
        let same_crate = |(idx, dep): &(usize, &SolverDep)| {
            idx != dep_idx
                && dep.path.is_none()
                && self.matching_path_patch(parent, dep).is_none()
                && dep.package == spv.deps[*dep_idx].package
                && (spv.is_workspace_member || !dep.optional)
        };
        let mut siblings = spv.deps.iter().enumerate().filter(same_crate);
        siblings.find_map(|(idx, _)| Some(self.dep_target(parent, *parent_ver, idx)?.0.bucket))
    }

    fn pick_next_decision(&self) -> Option<Atom> {
        // MRV across unassigned required (`!allow_absent`) SelKeys and PkgKeys.
        let mut best: Option<((usize, u8), Atom)> = None;
        for (sel_key, st) in &self.sels {
            if st.allow_absent || st.assigned.is_some() {
                continue;
            }
            let dom_len = st.buckets.len();
            if dom_len < 2 {
                continue;
            }
            let ranked = st.bucket_order.iter().copied();
            let first_b = self
                .sibling_bucket(sel_key)
                .into_iter()
                .chain(ranked)
                .find(|b| st.buckets.contains(b))?;
            let rank = (dom_len, 0u8);
            if best.as_ref().is_none_or(|(b, _)| rank < *b) {
                best = Some((rank, Atom::Sel(sel_key.clone(), first_b)));
            }
        }
        for (pkg_key, st) in &self.pkgs {
            if st.allow_absent || st.assigned.is_some() {
                continue;
            }
            let dom_len = st.versions.len();
            if dom_len < 2 {
                continue;
            }
            let first_v = match &pkg_key.source {
                PkgSource::Path(_) => *st.versions.iter().next()?,
                PkgSource::Registry => {
                    let slice = &self.crate_indices[&pkg_key.name];
                    let ranked = self.policy.rank_versions(
                        &pkg_key.name,
                        pkg_key.bucket,
                        slice,
                        &st.versions,
                    );
                    *ranked.first()?
                }
            };
            let rank = (dom_len, 1u8);
            if best.as_ref().is_none_or(|(b, _)| rank < *b) {
                best = Some((rank, Atom::Pkg(pkg_key.clone(), first_v)));
            }
        }
        best.map(|(_, atom)| atom)
    }

    /// The version that serves a dependency under the current assignment, and
    /// the bucket choice that led to it.
    fn dep_target(
        &self,
        parent: &PkgKey,
        parent_ver: usize,
        dep_idx: usize,
    ) -> Option<(PkgKey, usize, Option<Atom>)> {
        let dep = &self.pkg_ver(parent, parent_ver).deps[dep_idx];
        if let Some(dir) = &dep.path {
            let (child, _) = self.path_by_dir.get(dir)?;
            return Some((child.clone(), self.pkgs.get(child)?.assigned?, None));
        }
        if let Some((child, _)) = self.matching_path_patch(parent, dep) {
            return Some((child.clone(), self.pkgs.get(&child)?.assigned?, None));
        }
        let buckets = self.dep_buckets(dep);
        let (bucket, choice) = if buckets.len() > 1 {
            let sel_key = SelKey {
                parent: parent.clone(),
                parent_ver,
                dep_idx,
            };
            let bucket = self.sels.get(&sel_key)?.assigned?;
            (bucket, Some(Atom::Sel(sel_key, bucket)))
        } else {
            (*buckets.keys().next()?, None)
        };
        let child = PkgKey {
            name: dep.package.clone(),
            source: PkgSource::Registry,
            bucket,
        };
        let ver = self.pkgs.get(&child)?.assigned?;
        Some((child, ver, choice))
    }

    /// Follow the features of the current assignment. Returns the optional
    /// dependencies they activate and the first feature that cannot be turned on.
    ///
    /// These are the rules of Cargo's dependency resolver, which do not depend on
    /// the resolver version: all features of the members are on, features unify
    /// over all dependency kinds and targets, and `dep?/feature` also activates
    /// `dep`. The build engine narrows them later.
    fn active_features(&self) -> (OptionalEdges, Option<Conflict>) {
        let mut pass = FeaturePass {
            solver: self,
            edges: OptionalEdges::new(),
            conflict: None,
            seen: BTreeSet::new(),
            queue: VecDeque::new(),
        };
        for (key, spv) in self.path_by_dir.values() {
            if spv.is_workspace_member {
                let why = BTreeSet::new();
                pass.queue.push_back((key.clone(), None, why.clone()));
                for feature in spv.features.keys() {
                    let feature = Some(feature.clone());
                    pass.queue.push_back((key.clone(), feature, why.clone()));
                }
            }
        }
        while let Some((key, feature, why)) = pass.queue.pop_front() {
            if pass.seen.insert((key.clone(), feature.clone())) {
                pass.visit(&key, feature.as_deref(), &why);
            }
        }
        (pass.edges, pass.conflict)
    }

    fn solve(mut self, request: &ResolveRequest<'_>) -> Result<ResolveOutcome> {
        // Seed path packages at decision level 0.
        let path_entries: Vec<(PkgKey, SolverPkgVer)> =
            self.path_by_dir.values().cloned().collect();
        for (pkg_key, spv) in &path_entries {
            self.pkgs.insert(
                pkg_key.clone(),
                PkgState {
                    // Others are locked only if a member needs them.
                    allow_absent: !spv.is_workspace_member,
                    allow_absent_reason: None,
                    versions: BTreeSet::from([0]),
                    all_versions: BTreeSet::from([0]),
                    pruned_reasons: BTreeMap::new(),
                    assigned: None,
                    assigned_level: 0,
                    assigned_reason: None,
                },
            );
            if let Some(link) = &spv.links {
                self.links_index
                    .entry(link.clone())
                    .or_default()
                    .insert((pkg_key.clone(), 0));
            }
        }

        // Prefetch all direct registry deps of the members in bounded waves.
        let initial_crates: Vec<String> = path_entries
            .iter()
            .filter(|(_, spv)| spv.is_workspace_member)
            .flat_map(|(key, spv)| {
                spv.deps
                    .iter()
                    .filter(|d| d.path.is_none() && self.matching_path_patch(key, d).is_none())
                    .map(|d| d.package.clone())
            })
            .collect();
        self.prefetch_missing(&initial_crates)?;

        let mut edges;
        loop {
            match self.propagate()? {
                Ok(()) => {}
                Err(conflict) => {
                    self.resolve_conflict(conflict)?;
                    continue;
                }
            }
            if let Some(decision) = self.pick_next_decision() {
                if let Err(conflict) = self.push_decision(decision) {
                    self.resolve_conflict(conflict)?;
                }
                continue;
            }
            // Candidate assignment reached: add the optional dependencies that its
            // features activate, and search on if they are new.
            let missing_feature;
            (edges, missing_feature) = self.active_features();
            let conflict = match self.require_optional_edges(&edges)? {
                Ok(true) => continue,
                Ok(false) => missing_feature,
                Err(conflict) => Some(conflict),
            };
            if let Some(conflict) = conflict {
                self.resolve_conflict(conflict)?;
                continue;
            }
            break;
        }

        // Check for any resolved dependency targeting an alternate registry.
        for (pkg_key, st) in &self.pkgs {
            let Some(ver_idx) = st.assigned.filter(|_| !st.allow_absent) else {
                continue;
            };
            let spv = self.pkg_ver(pkg_key, ver_idx);
            for (dep_idx, dep) in spv.deps.iter().enumerate() {
                if let Some(reg) = &dep.registry
                    && !self.is_active_registry(reg)
                    && (!dep.optional || edges.contains_key(&(pkg_key.clone(), ver_idx, dep_idx)))
                {
                    return Err(Error::operational(
                        "conformance.registry_unsupported",
                        format!(
                            "`{} {}` depends on `{}` from alternate registry `{reg}`; rerun with --via cargo",
                            spv.name, spv.vers, dep.package
                        ),
                    ));
                }
            }
        }

        self.build_outcome(request, &edges)
    }

    fn build_outcome(
        &self,
        request: &ResolveRequest<'_>,
        edges: &OptionalEdges,
    ) -> Result<ResolveOutcome> {
        let mut packages = Vec::new();
        let active_pkgs: Vec<(PkgKey, usize)> = self
            .pkgs
            .iter()
            .filter_map(|(k, st)| {
                if !st.allow_absent {
                    st.assigned.map(|v| (k.clone(), v))
                } else {
                    None
                }
            })
            .collect();

        for (pkg_key, ver_idx) in &active_pkgs {
            let spv = self.pkg_ver(pkg_key, *ver_idx);
            let source = match spv.source {
                PkgSource::Path(_) => None,
                PkgSource::Registry => Some(self.active_lock_source.clone()),
            };
            let mut dep_ids = BTreeSet::new();
            for (dep_idx, dep) in spv.deps.iter().enumerate() {
                if dep.optional && !edges.contains_key(&(pkg_key.clone(), *ver_idx, dep_idx)) {
                    continue;
                }
                if let Some((ck, cv, _)) = self.dep_target(pkg_key, *ver_idx, dep_idx) {
                    let cspv = self.pkg_ver(&ck, cv);
                    let child_source = match cspv.source {
                        PkgSource::Path(_) => None,
                        PkgSource::Registry => Some(self.active_lock_source.clone()),
                    };
                    dep_ids.insert(PackageId {
                        name: cspv.name.clone(),
                        version: Some(cspv.vers.to_string()),
                        source: child_source,
                    });
                }
            }
            packages.push(LockPackage {
                name: spv.name.clone(),
                version: spv.vers.clone(),
                source,
                checksum: spv.checksum.clone(),
                dependencies: dep_ids.into_iter().collect(),
                replace: None,
            });
        }

        self.reject_active_cycles(&active_pkgs, edges)?;

        let (version, header_comments) = if !request.generate_fresh
            && let Some(existing) = request.existing_lock
        {
            (existing.version, existing.header_comments.clone())
        } else {
            (LockVersion::V4, Vec::new())
        };

        let active_keys: BTreeSet<&PkgKey> = active_pkgs.iter().map(|(k, _)| k).collect();
        let mut patch_unused = Vec::new();
        for dir in &self.patch_specs_path_dirs {
            if let Some((pkg_key, spv)) = self.path_by_dir.get(dir)
                && !active_keys.contains(pkg_key)
            {
                patch_unused.push(crate::lock::PatchUnused {
                    name: spv.name.clone(),
                    version: spv.vers.clone(),
                    source: None,
                });
            }
        }
        for (name, reqs) in &self.patched_registry {
            for req in reqs {
                let used = active_pkgs.iter().any(|(k, v)| {
                    matches!(k.source, PkgSource::Registry) && {
                        let spv = self.pkg_ver(k, *v);
                        spv.name == *name && req.matches(&spv.vers)
                    }
                });
                if !used
                    && let Some(ver) = self
                        .crate_indices
                        .get(name)
                        .and_then(|slice| slice.iter().find(|v| req.matches(&v.vers)))
                {
                    patch_unused.push(crate::lock::PatchUnused {
                        name: name.clone(),
                        version: ver.vers.clone(),
                        source: Some(self.active_lock_source.clone()),
                    });
                }
            }
        }
        patch_unused.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.version.cmp(&b.version))
                .then_with(|| a.source.is_some().cmp(&b.source.is_some()))
        });
        patch_unused.dedup();

        let lock = CargoLock {
            version,
            packages,
            patch_unused,
            metadata: None,
            header_comments,
        };
        let resolved_crates = lock.packages.len();
        Ok(ResolveOutcome {
            lock,
            resolved_crates,
            resolver_version: self.policy.resolver_version,
        })
    }

    /// Reject directed cycles in active `Normal` / `Build` dependency edges
    /// (excluding `Dev` edges, which Cargo permits).
    fn reject_active_cycles(
        &self,
        active_pkgs: &[(PkgKey, usize)],
        edges: &OptionalEdges,
    ) -> Result<()> {
        let mut idx_by_pkg: BTreeMap<(PkgKey, usize), usize> = BTreeMap::new();
        for (i, pair) in active_pkgs.iter().enumerate() {
            idx_by_pkg.insert(pair.clone(), i);
        }
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); active_pkgs.len()];
        for (i, (pkg_key, ver_idx)) in active_pkgs.iter().enumerate() {
            let spv = self.pkg_ver(pkg_key, *ver_idx);
            for (dep_idx, dep) in spv.deps.iter().enumerate() {
                if dep.is_dev {
                    continue;
                }
                if dep.optional && !edges.contains_key(&(pkg_key.clone(), *ver_idx, dep_idx)) {
                    continue;
                }
                if let Some((ck, cv, _)) = self.dep_target(pkg_key, *ver_idx, dep_idx)
                    && let Some(&target_idx) = idx_by_pkg.get(&(ck, cv))
                {
                    adj[i].push(target_idx);
                }
            }
        }
        // 0 = unvisited, 1 = visiting (on stack), 2 = done
        let mut state = vec![0u8; active_pkgs.len()];
        let mut stack: Vec<usize> = Vec::new();
        fn dfs(
            u: usize,
            adj: &[Vec<usize>],
            state: &mut [u8],
            stack: &mut Vec<usize>,
        ) -> Option<Vec<usize>> {
            state[u] = 1;
            stack.push(u);
            for &v in &adj[u] {
                if state[v] == 1 {
                    let pos = stack.iter().position(|&x| x == v).unwrap_or(0);
                    let mut cycle = stack[pos..].to_vec();
                    cycle.push(v);
                    return Some(cycle);
                }
                if state[v] == 0
                    && let Some(cycle) = dfs(v, adj, state, stack)
                {
                    return Some(cycle);
                }
            }
            stack.pop();
            state[u] = 2;
            None
        }
        for start in 0..active_pkgs.len() {
            if state[start] == 0
                && let Some(cycle) = dfs(start, &adj, &mut state, &mut stack)
            {
                let chain: Vec<String> = cycle
                    .into_iter()
                    .map(|i| {
                        let (ref k, v) = active_pkgs[i];
                        let spv = self.pkg_ver(k, v);
                        format!("{} v{}", spv.name, spv.vers)
                    })
                    .collect();
                return Err(Error::operational(
                    "lock.cycle",
                    format!("cyclic package dependency: {}", chain.join(" -> ")),
                ));
            }
        }
        Ok(())
    }
}

fn direct_features_exist(
    target_features: &BTreeMap<String, Vec<FeatureValue>>,
    requested: &[String],
) -> bool {
    requested
        .iter()
        .all(|name| target_features.contains_key(name))
}

/// Whether `[features]` only names what exists, given the name and optionality of
/// all dependencies, also dev-dependencies. Cargo refuses such a manifest and
/// skips such a version in an index.
fn has_valid_features<'d>(
    features: &BTreeMap<String, Vec<FeatureValue>>,
    deps: impl Iterator<Item = (&'d str, bool)>,
) -> bool {
    let mut optional: BTreeMap<&str, bool> = BTreeMap::new();
    for (name, is_optional) in deps {
        *optional.entry(name).or_default() |= is_optional;
    }
    let mut used = BTreeSet::new();
    let valid = features.values().flatten().all(|value| match value {
        FeatureValue::Feature(name) => features.contains_key(name),
        FeatureValue::Dep(name) => {
            used.insert(name.as_str());
            optional.get(name.as_str()) == Some(&true)
        }
        FeatureValue::DepFeature { dep, feature, weak } => {
            used.insert(dep.as_str());
            !feature.contains('/')
                && optional
                    .get(dep.as_str())
                    .is_some_and(|optional| *optional || !weak)
        }
    });
    valid
        && optional
            .iter()
            .all(|(name, opt)| !opt || used.contains(name))
}

/// Run Cargo-independent dependency resolution over a network-free [`IndexSource`].
pub fn resolve(
    request: &ResolveRequest<'_>,
    index: &mut dyn IndexSource,
) -> Result<ResolveOutcome> {
    let resolver_version =
        select_resolver_version(request.workspace, request.root_info, &request.path_packages)?;
    for package in &request.path_packages {
        let deps = package.deps.iter().map(|d| (d.name.as_str(), d.optional));
        if !has_valid_features(&package.features, deps) {
            return Err(Error::operational(
                "lock.unresolvable",
                format!(
                    "[features] of `{}` names a feature or an optional dependency that does not exist",
                    package.name
                ),
            ));
        }
    }
    let mut policy = Policy::build(request, resolver_version)?;
    if policy.pin_locked {
        match Solver::new(request, policy.clone(), index)?.solve(request) {
            // The manifests have changed so that a locked crate has to move.
            Err(error) if error.code == "lock.unresolvable" => policy.pin_locked = false,
            done => return done,
        }
    }
    Solver::new(request, policy, index)?.solve(request)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        build_manifest::{parse_build_manifest_with_root, parse_feature_value, parse_root},
        manifest::{load_workspace, path_closure_manifests},
    };

    struct FakeIndex {
        source: LockSource,
        crates: BTreeMap<String, Vec<IndexCrateVersion>>,
        prefetched: Vec<Vec<String>>,
    }

    impl FakeIndex {
        fn new(source: LockSource) -> Self {
            Self {
                source,
                crates: BTreeMap::new(),
                prefetched: Vec::new(),
            }
        }

        fn insert(&mut self, mut ver: IndexCrateVersion) {
            // Add implicit optional features just like sparse index reader.
            let named: BTreeSet<String> = ver
                .features
                .values()
                .flatten()
                .filter_map(|v| match v {
                    FeatureValue::Dep(d) => Some(d.clone()),
                    _ => None,
                })
                .collect();
            for dep in &ver.deps {
                if dep.optional
                    && dep.kind != DepKind::Dev
                    && !named.contains(&dep.name)
                    && !ver.features.contains_key(&dep.name)
                {
                    ver.features
                        .insert(dep.name.clone(), vec![FeatureValue::Dep(dep.name.clone())]);
                }
            }
            let list = self.crates.entry(ver.name.clone()).or_default();
            list.push(ver);
            list.sort_by(|a, b| b.vers.cmp(&a.vers));
        }
    }

    impl IndexSource for FakeIndex {
        fn lock_source(&self) -> LockSource {
            self.source.clone()
        }

        fn versions(&mut self, crate_name: &str) -> Result<&[IndexCrateVersion]> {
            self.crates
                .get(crate_name)
                .map(Vec::as_slice)
                .ok_or_else(|| {
                    Error::operational(
                        "registry.index_missing",
                        format!("missing crate {crate_name}"),
                    )
                })
        }

        fn prefetch(&mut self, crate_names: &[String]) -> Result<()> {
            if !crate_names.is_empty() {
                self.prefetched.push(crate_names.to_vec());
            }
            Ok(())
        }
    }

    fn mk_ver(name: &str, v: &str) -> IndexCrateVersion {
        IndexCrateVersion {
            name: name.to_string(),
            vers: Version::parse(v).expect("ver"),
            deps: Vec::new(),
            cksum: "a".repeat(64),
            features: BTreeMap::new(),
            yanked: false,
            links: None,
            rust_version: None,
        }
    }

    fn mk_dep(name: &str, req: &str) -> IndexDep {
        IndexDep {
            name: name.to_string(),
            package: name.to_string(),
            req: VersionReq::parse(req).expect("req"),
            features: Vec::new(),
            optional: false,
            default_features: true,
            target: None,
            kind: DepKind::Normal,
            registry: None,
        }
    }

    fn load_test_ws(
        dir: &Path,
        root_toml: &str,
        files: &[(&str, &str)],
    ) -> (Workspace, RootInfo, Vec<BuildManifest>) {
        std::fs::create_dir_all(dir).expect("mkdir");
        std::fs::write(dir.join("Cargo.toml"), root_toml).expect("root toml");
        for (rel, body) in files {
            let p = dir.join(rel);
            std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
            std::fs::write(p, body).expect("write");
        }
        let host = Host::real();
        let ws = load_workspace(&host, &dir.join("Cargo.toml")).expect("ws");
        let root_info = parse_root(&host, &ws.manifest_path).expect("root info");
        let closure = path_closure_manifests(&host, &ws).expect("closure");
        let path_packages = closure
            .into_iter()
            .map(|(_, own_ws_root, m)| {
                parse_build_manifest_with_root(&host, &m.path, Some(&own_ws_root))
                    .expect("build manifest")
            })
            .collect();
        (ws, root_info, path_packages)
    }

    #[test]
    fn test_resolver_default_follows_root_package_or_members() {
        let member = |edition: &str| {
            format!("[package]\nname = \"m\"\nversion = \"0.1.0\"\nedition = \"{edition}\"\n")
        };
        for (tag, root, member_edition, want) in [
            ("2018", "edition = \"2018\"\n", "2024", ResolverVersion::V1),
            ("2021", "edition = \"2021\"\n", "2024", ResolverVersion::V2),
            ("2024", "edition = \"2024\"\n", "2018", ResolverVersion::V3),
            (
                "package-resolver",
                "edition = \"2018\"\nresolver = \"2\"\n",
                "2018",
                ResolverVersion::V2,
            ),
            ("virtual-2024", "", "2024", ResolverVersion::V3),
            ("virtual-2018", "", "2018", ResolverVersion::V1),
        ] {
            let dir = xqua_test_support::scratch(&format!("resolver-default-{tag}"));
            let package = if root.is_empty() {
                String::new()
            } else {
                format!("[package]\nname = \"root\"\nversion = \"0.1.0\"\n{root}")
            };
            let (ws, root_info, path_packages) = load_test_ws(
                &dir,
                &format!("{package}[workspace]\nmembers = [\"m\"]\n"),
                &[("m/Cargo.toml", &member(member_edition))],
            );
            let got = select_resolver_version(&ws, &root_info, &path_packages).expect("resolver");
            assert_eq!(got, want, "{tag}");
        }
    }

    #[test]
    fn test_update_spec_parse() {
        assert_eq!(
            UpdateSpec::parse("serde").expect("bare"),
            UpdateSpec {
                name: "serde".to_string(),
                version: None,
            }
        );
        assert_eq!(
            UpdateSpec::parse("serde@1.0.210").expect("@ver"),
            UpdateSpec {
                name: "serde".to_string(),
                version: Some(Version::new(1, 0, 210)),
            }
        );
        assert_eq!(
            UpdateSpec::parse("serde:1.0.210").expect(":ver"),
            UpdateSpec {
                name: "serde".to_string(),
                version: Some(Version::new(1, 0, 210)),
            }
        );
        assert_eq!(
            UpdateSpec::parse("").expect_err("empty").code,
            "lock.bad_arg"
        );
        assert_eq!(
            UpdateSpec::parse("serde@bad").expect_err("bad ver").code,
            "lock.bad_arg"
        );
    }

    #[test]
    fn test_multi_bucket_backtracking_and_links_uniqueness() {
        let dir = xqua_test_support::scratch("resolve-multibucket-links");
        let (ws, root_info, path_packages) = load_test_ws(
            &dir,
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\nfoo = \">=1.0, <3.0\"\nbar = \"^1.0\"\n",
            &[("src/lib.rs", "pub fn f() {}\n")],
        );

        let mut index = FakeIndex::new(LockSource::registry(
            "https://github.com/rust-lang/crates.io-index",
        ));
        // foo 2.0.0 and 1.0.0 both claim links = "libfoo"; bar 1.1.0 requires foo ^2.0
        // (wait: bar 1.1.0 requires non-existent or links collision, while bar 1.0.0 requires foo ^1.0).
        // Because app requires foo >=1.0,<3.0, SelKey tries Major(2) first, then backjumps to Major(1)
        // when bar 1.1.0 fails and bar 1.0.0 requires foo ^1.0 (which collides on links with foo 2.0.0!).
        let mut foo2 = mk_ver("foo", "2.0.0");
        foo2.links = Some("libfoo".to_string());
        let mut foo1 = mk_ver("foo", "1.0.0");
        foo1.links = Some("libfoo".to_string());
        index.insert(foo2);
        index.insert(foo1);

        let mut bar11 = mk_ver("bar", "1.1.0");
        bar11.deps.push(mk_dep("missing_dep", "^1.0"));
        let mut bar10 = mk_ver("bar", "1.0.0");
        bar10.deps.push(mk_dep("foo", "^1.0"));
        index.insert(bar11);
        index.insert(bar10);
        index.crates.insert("missing_dep".to_string(), Vec::new());

        let req = ResolveRequest {
            workspace: &ws,
            root_info: &root_info,
            path_packages,
            existing_lock: None,
            generate_fresh: true,
            update_specs: Vec::new(),
            precise: None,
            msrv_cap: None,
        };
        let outcome = resolve(&req, &mut index).expect("resolve multi-bucket");
        assert_eq!(outcome.resolver_version, ResolverVersion::V2);
        let foo_pkg = outcome
            .lock
            .packages
            .iter()
            .find(|p| p.name == "foo")
            .expect("foo");
        assert_eq!(foo_pkg.version, Version::new(1, 0, 0));
        let bar_pkg = outcome
            .lock
            .packages
            .iter()
            .find(|p| p.name == "bar")
            .expect("bar");
        assert_eq!(bar_pkg.version, Version::new(1, 0, 0));
    }

    #[test]
    fn test_resolver_v1_vs_v2_weak_dep_features_and_v3_msrv() {
        // 1. V1 unifies Normal + Host so `b?/need` fires when `b` is Normal and `a` is Build;
        // The lock is the same for V2: Cargo narrows features only when it builds.
        let dir_v1 = xqua_test_support::scratch("resolve-v1-weak");
        let (ws1, ri1, pp1) = load_test_ws(
            &dir_v1,
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2018\"\n\n\
             [dependencies]\nb = \"^1.0\"\n\n\
             [build-dependencies]\na = { version = \"^1.0\", features = [\"use_b\"] }\n",
            &[("src/lib.rs", "pub fn f() {}\n")],
        );
        let dir_v2 = xqua_test_support::scratch("resolve-v2-weak");
        let (ws2, ri2, pp2) = load_test_ws(
            &dir_v2,
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\nb = \"^1.0\"\n\n\
             [build-dependencies]\na = { version = \"^1.0\", features = [\"use_b\"] }\n",
            &[("src/lib.rs", "pub fn f() {}\n")],
        );

        let mut index = FakeIndex::new(LockSource::registry(
            "https://github.com/rust-lang/crates.io-index",
        ));
        let mut a = mk_ver("a", "1.0.0");
        let mut b_opt = mk_dep("b", "^1.0");
        b_opt.optional = true;
        a.deps.push(b_opt);
        a.features.insert(
            "use_b".to_string(),
            vec![FeatureValue::DepFeature {
                dep: "b".to_string(),
                feature: "need".to_string(),
                weak: true,
            }],
        );
        index.insert(a);

        // b@1.1.0 lacks `need`, b@1.0.0 has `need` (so both must pick 1.0.0).
        let b11 = mk_ver("b", "1.1.0");
        let mut b10 = mk_ver("b", "1.0.0");
        b10.features.insert("need".to_string(), Vec::new());
        index.insert(b11);
        index.insert(b10);

        let out1 = resolve(
            &ResolveRequest {
                workspace: &ws1,
                root_info: &ri1,
                path_packages: pp1,
                existing_lock: None,
                generate_fresh: true,
                update_specs: Vec::new(),
                precise: None,
                msrv_cap: None,
            },
            &mut index,
        )
        .expect("v1 resolves");
        assert_eq!(out1.resolver_version, ResolverVersion::V1);
        assert_eq!(
            out1.lock
                .packages
                .iter()
                .find(|p| p.name == "b")
                .expect("b")
                .version,
            Version::new(1, 0, 0)
        );

        let out2 = resolve(
            &ResolveRequest {
                workspace: &ws2,
                root_info: &ri2,
                path_packages: pp2,
                existing_lock: None,
                generate_fresh: true,
                update_specs: Vec::new(),
                precise: None,
                msrv_cap: None,
            },
            &mut index,
        )
        .expect("v2 resolves");
        assert_eq!(out2.resolver_version, ResolverVersion::V2);
        assert_eq!(
            out2.lock
                .packages
                .iter()
                .find(|p| p.name == "b")
                .expect("b")
                .version,
            Version::new(1, 0, 0)
        );

        // 2. V3 MSRV preference: edition 2024 selects V3 and picks 1.0.0 (MSRV 1.80) over 1.2.0 (MSRV 1.99).
        let dir_v3 = xqua_test_support::scratch("resolve-v3-msrv");
        let (ws3, ri3, pp3) = load_test_ws(
            &dir_v3,
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.85\"\n\n\
             [dependencies]\nmsrvpkg = \"^1.0\"\n",
            &[("src/lib.rs", "pub fn f() {}\n")],
        );
        let mut m12 = mk_ver("msrvpkg", "1.2.0");
        m12.rust_version = Some(Version::new(1, 99, 0));
        let mut m10 = mk_ver("msrvpkg", "1.0.0");
        m10.rust_version = Some(Version::new(1, 80, 0));
        index.insert(m12);
        index.insert(m10);

        let out3 = resolve(
            &ResolveRequest {
                workspace: &ws3,
                root_info: &ri3,
                path_packages: pp3,
                existing_lock: None,
                generate_fresh: true,
                update_specs: Vec::new(),
                precise: None,
                msrv_cap: Some(Version::new(1, 85, 0)),
            },
            &mut index,
        )
        .expect("v3 resolves");
        assert_eq!(out3.resolver_version, ResolverVersion::V3);
        assert_eq!(
            out3.lock
                .packages
                .iter()
                .find(|p| p.name == "msrvpkg")
                .expect("msrvpkg")
                .version,
            Version::new(1, 0, 0)
        );
    }

    #[test]
    fn test_locked_update_precise_and_preflight_refusals() {
        let dir = xqua_test_support::scratch("resolve-locked-precise-preflight");
        let (ws, root_info, path_packages) = load_test_ws(
            &dir,
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\nleaf = \"^1.0\"\nstay = \"^1.0\"\n",
            &[("src/lib.rs", "pub fn f() {}\n")],
        );
        let mut index = FakeIndex::new(LockSource::registry(
            "https://github.com/rust-lang/crates.io-index",
        ));
        index.insert(mk_ver("leaf", "1.2.0"));
        let mut leaf_yanked = mk_ver("leaf", "1.0.5");
        leaf_yanked.yanked = true;
        index.insert(leaf_yanked);

        index.insert(mk_ver("stay", "1.5.0"));
        let mut stay_yanked = mk_ver("stay", "1.0.0");
        stay_yanked.yanked = true;
        index.insert(stay_yanked);

        let existing_lock = CargoLock {
            version: LockVersion::V3,
            packages: vec![
                LockPackage {
                    name: "app".to_string(),
                    version: Version::new(0, 1, 0),
                    source: None,
                    checksum: None,
                    dependencies: vec![
                        PackageId {
                            name: "leaf".to_string(),
                            version: Some("1.2.0".to_string()),
                            source: None,
                        },
                        PackageId {
                            name: "stay".to_string(),
                            version: Some("1.0.0".to_string()),
                            source: None,
                        },
                    ],
                    replace: None,
                },
                LockPackage {
                    name: "leaf".to_string(),
                    version: Version::new(1, 2, 0),
                    source: Some(index.lock_source()),
                    checksum: Some("a".repeat(64)),
                    dependencies: Vec::new(),
                    replace: None,
                },
                LockPackage {
                    name: "stay".to_string(),
                    version: Version::new(1, 0, 0),
                    source: Some(index.lock_source()),
                    checksum: Some("a".repeat(64)),
                    dependencies: Vec::new(),
                    replace: None,
                },
            ],
            patch_unused: Vec::new(),
            metadata: None,
            header_comments: Vec::new(),
        };

        // `--precise 1.0.5` selects yanked leaf@1.0.5 while keeping locked yanked stay@1.0.0 and V3.
        let out = resolve(
            &ResolveRequest {
                workspace: &ws,
                root_info: &root_info,
                path_packages: path_packages.clone(),
                existing_lock: Some(&existing_lock),
                generate_fresh: false,
                update_specs: vec![UpdateSpec::parse("leaf").expect("spec")],
                precise: Some(Version::new(1, 0, 5)),
                msrv_cap: None,
            },
            &mut index,
        )
        .expect("precise update");
        assert_eq!(out.lock.version, LockVersion::V3);
        assert_eq!(
            out.lock
                .packages
                .iter()
                .find(|p| p.name == "leaf")
                .expect("leaf")
                .version,
            Version::new(1, 0, 5)
        );
        assert_eq!(
            out.lock
                .packages
                .iter()
                .find(|p| p.name == "stay")
                .expect("stay")
                .version,
            Version::new(1, 0, 0)
        );

        // Preflight refuses .cargo/config.toml [source.*] override.
        let host = Host::real();
        preflight_native_support(&host, &ws, Some(&existing_lock), false, None)
            .expect("clean preflight");
        std::fs::create_dir_all(dir.join(".cargo")).expect(".cargo");
        std::fs::write(
            dir.join(".cargo/config.toml"),
            "[source.crates-io]\nreplace-with = \"vendored\"\n",
        )
        .expect("config");
        let err = preflight_native_support(&host, &ws, Some(&existing_lock), false, None)
            .expect_err("config override");
        assert_eq!(err.code, "conformance.config_override_unsupported");
    }

    #[test]
    fn test_alt_registry_in_index_dep_and_unresolvable_error() {
        let dir = xqua_test_support::scratch("resolve-alt-reg-unsat");
        let (ws, root_info, path_packages) = load_test_ws(
            &dir,
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\nalt = \"^1.0\"\n",
            &[("src/lib.rs", "pub fn f() {}\n")],
        );
        let mut index = FakeIndex::new(LockSource::registry(
            "https://github.com/rust-lang/crates.io-index",
        ));
        let mut alt = mk_ver("alt", "1.0.0");
        let mut d = mk_dep("priv", "^1.0");
        d.registry = Some("https://private.example.com/index".to_string());
        alt.deps.push(d);
        index.insert(alt);
        index.insert(mk_ver("priv", "1.0.0"));

        let err = resolve(
            &ResolveRequest {
                workspace: &ws,
                root_info: &root_info,
                path_packages: path_packages.clone(),
                existing_lock: None,
                generate_fresh: true,
                update_specs: Vec::new(),
                precise: None,
                msrv_cap: None,
            },
            &mut index,
        )
        .expect_err("alt registry refused");
        assert_eq!(err.code, "conformance.registry_unsupported");

        // Unresolvable crate returns `lock.unresolvable`.
        let dir2 = xqua_test_support::scratch("resolve-unsat");
        let (ws2, ri2, pp2) = load_test_ws(
            &dir2,
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\nnope = \"^9.0\"\n",
            &[("src/lib.rs", "pub fn f() {}\n")],
        );
        index.insert(mk_ver("nope", "1.0.0"));
        let err = resolve(
            &ResolveRequest {
                workspace: &ws2,
                root_info: &ri2,
                path_packages: pp2,
                existing_lock: None,
                generate_fresh: true,
                update_specs: Vec::new(),
                precise: None,
                msrv_cap: None,
            },
            &mut index,
        )
        .expect_err("unsat");
        assert_eq!(err.code, "lock.unresolvable");

        // The closure includes member dev-deps, ignores inactive optional deps and dev-deps of
        // path packages that are no members (as Cargo does),
        // prefetches frontier crates, and passes CargoLock serialize + validate_lock.
        let dir3 = xqua_test_support::scratch("resolve-universal-closure");
        let ext_dir = dir3.join("ext");
        std::fs::create_dir_all(ext_dir.join("src")).expect("ext");
        std::fs::write(
            ext_dir.join("Cargo.toml"),
            "[package]\nname = \"ext\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nreg_opt = { version = \"^1.0\", optional = true }\n\
             [dev-dependencies]\next_dev_only = \"^1.0\"\n",
        )
        .expect("ext toml");
        std::fs::write(ext_dir.join("src/lib.rs"), "pub fn e() {}\n").expect("ext lib");
        let ws3_dir = dir3.join("ws");
        let (ws3, ri3, pp3) = load_test_ws(
            &ws3_dir,
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\next = { path = \"../ext\" }\n\
             [dev-dependencies]\nmem_dev = \"^1.0\"\n",
            &[("src/lib.rs", "pub fn f() {}\n")],
        );
        index.insert(mk_ver("reg_opt", "1.0.0"));
        index.insert(mk_ver("mem_dev", "1.0.0"));
        index.insert(mk_ver("ext_dev_only", "1.0.0"));
        index.prefetched.clear();

        let out = resolve(
            &ResolveRequest {
                workspace: &ws3,
                root_info: &ri3,
                path_packages: pp3,
                existing_lock: None,
                generate_fresh: true,
                update_specs: Vec::new(),
                precise: None,
                msrv_cap: None,
            },
            &mut index,
        )
        .expect("universal closure");
        assert!(!index.prefetched.is_empty(), "prefetch must be invoked");
        let names: BTreeSet<&str> = out.lock.packages.iter().map(|p| p.name.as_str()).collect();
        assert!(names.contains("app"));
        assert!(names.contains("ext"));
        assert!(!names.contains("reg_opt"));
        assert!(names.contains("mem_dev"));
        assert!(!names.contains("ext_dev_only"));

        let serialized = out.lock.serialize().expect("serialize");
        let reparsed = CargoLock::parse(serialized.as_bytes()).expect("reparse");
        ws3.validate_lock(&Host::real(), &reparsed)
            .expect("validate_lock");
    }

    /// Resolve a fresh lock for one package with the given `[dependencies]`.
    fn generate(tag: &str, deps: &str, index: &mut FakeIndex) -> Result<ResolveOutcome> {
        let (ws, root_info, path_packages) = load_test_ws(
            &xqua_test_support::scratch(tag),
            &format!(
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n{deps}\n"
            ),
            &[("src/lib.rs", "pub fn f() {}\n")],
        );
        resolve(
            &ResolveRequest {
                workspace: &ws,
                root_info: &root_info,
                path_packages,
                existing_lock: None,
                generate_fresh: true,
                update_specs: Vec::new(),
                precise: None,
                msrv_cap: None,
            },
            index,
        )
    }

    fn crates_io_index() -> FakeIndex {
        FakeIndex::new(LockSource::registry(
            "https://github.com/rust-lang/crates.io-index",
        ))
    }

    fn mk_opt(name: &str, req: &str) -> IndexDep {
        IndexDep {
            optional: true,
            ..mk_dep(name, req)
        }
    }

    fn locked(outcome: &ResolveOutcome) -> Vec<String> {
        outcome
            .lock
            .packages
            .iter()
            .map(|p| format!("{} {}", p.name, p.version))
            .collect()
    }

    /// The shape of `cfg-if 1.0.0`: no active dependency, but an optional
    /// `compiler_builtins` that leads to crates with conflicting versions.
    #[test]
    fn test_inactive_optional_deps_are_not_searched() {
        let mut index = crates_io_index();
        let mut cfg_if = mk_ver("cfg-if", "1.0.0");
        cfg_if.deps = vec![
            mk_opt("compiler_builtins", "^0.1"),
            mk_opt("rustc-std-workspace-core", "^1.0"),
        ];
        cfg_if.features.insert(
            "rustc-dep-of-std".to_string(),
            vec![
                FeatureValue::Dep("compiler_builtins".to_string()),
                FeatureValue::Dep("rustc-std-workspace-core".to_string()),
            ],
        );
        index.insert(cfg_if);
        index.insert(mk_ver("rustc-std-workspace-core", "1.0.0"));
        // No version of `cc` works, so following the edge cannot succeed.
        let mut builtins = mk_ver("compiler_builtins", "0.1.0");
        builtins.deps.push(mk_opt("cc", "^1.0"));
        index.insert(builtins);
        for patch in 0..5 {
            let mut cc = mk_ver("cc", &format!("1.0.{patch}"));
            cc.deps.push(mk_dep("cfg-if", "^2.0"));
            index.insert(cc);
        }

        let out = generate(
            "resolve-inactive-optional",
            "[dependencies]\ncfg-if = \"=1.0.0\"",
            &mut index,
        )
        .expect("resolves without the optional crates");
        assert_eq!(locked(&out), ["app 0.1.0", "cfg-if 1.0.0"]);
        assert_eq!(
            index.prefetched.concat(),
            ["cfg-if"],
            "crates behind inactive optional dependencies must not be loaded"
        );
    }

    /// Optional dependencies come in through default features, requested
    /// features, `dep/feature`, weak `dep?/feature` (as in Cargo) and features
    /// of the member, and only then get an edge in the lock.
    #[test]
    fn test_active_optional_deps_are_locked() {
        let mut index = crates_io_index();
        let mut lib = mk_ver("lib", "1.0.0");
        for name in ["by_default", "asked", "strong", "weak", "unused", "leaf"] {
            lib.deps.push(mk_opt(name, "^1.0"));
        }
        let dep = |name: &str| FeatureValue::Dep(name.to_string());
        let sub = |name: &str, weak: bool| FeatureValue::DepFeature {
            dep: name.to_string(),
            feature: "extra".to_string(),
            weak,
        };
        for (feature, values) in [
            ("default", vec![FeatureValue::Feature("std".to_string())]),
            ("std", vec![dep("by_default"), sub("weak", true)]),
            ("ask", vec![dep("asked"), sub("strong", false)]),
            ("never", vec![dep("unused"), dep("leaf")]),
        ] {
            lib.features.insert(feature.to_string(), values);
        }
        index.insert(lib);
        for name in ["by_default", "asked", "unused", "member_opt", "leaf"] {
            index.insert(mk_ver(name, "1.0.0"));
        }
        for name in ["strong", "weak"] {
            let mut ver = mk_ver(name, "1.0.0");
            ver.deps.push(mk_opt("leaf", "^1.0"));
            ver.features.insert("extra".to_string(), vec![dep("leaf")]);
            index.insert(ver);
        }

        let out = generate(
            "resolve-active-optional",
            "[dependencies]\nlib = { version = \"1\", features = [\"ask\"] }\n\
             member_opt = { version = \"1\", optional = true }",
            &mut index,
        )
        .expect("resolves");
        assert_eq!(
            locked(&out),
            [
                "app 0.1.0",
                "asked 1.0.0",
                "by_default 1.0.0",
                "leaf 1.0.0",
                "lib 1.0.0",
                "member_opt 1.0.0",
                "strong 1.0.0",
                "weak 1.0.0",
            ]
        );
        // `leaf` is locked for others, but `lib` itself does not use it.
        let lib = out.lock.packages.iter().find(|p| p.name == "lib");
        let edges: Vec<&str> = lib
            .expect("lib")
            .dependencies
            .iter()
            .map(|d| d.name.as_str())
            .collect();
        assert_eq!(edges, ["asked", "by_default", "strong", "weak"]);
    }

    /// An optional dependency that becomes active late still constrains the
    /// versions chosen before, also when its requirement spans several buckets.
    #[test]
    fn test_active_optional_dep_backtracks_versions() {
        let mut index = crates_io_index();
        let mut lib = mk_ver("lib", "1.0.0");
        lib.deps = vec![mk_opt("shared", "=1.0.0"), mk_opt("wide", ">=1, <3")];
        lib.features.insert(
            "default".to_string(),
            vec![
                FeatureValue::Dep("shared".to_string()),
                FeatureValue::Dep("wide".to_string()),
            ],
        );
        index.insert(lib);
        index.insert(mk_ver("shared", "1.0.0"));
        index.insert(mk_ver("shared", "1.1.0"));
        index.insert(mk_ver("wide", "1.0.0"));
        let mut wide2 = mk_ver("wide", "2.0.0");
        wide2.deps.push(mk_dep("shared", "^1.1"));
        index.insert(wide2);

        let out = generate(
            "resolve-optional-backtrack",
            "[dependencies]\nlib = \"1\"\nshared = \"1\"",
            &mut index,
        )
        .expect("resolves");
        assert_eq!(
            locked(&out),
            ["app 0.1.0", "lib 1.0.0", "shared 1.0.0", "wide 1.0.0"]
        );
    }

    fn mk_features(ver: &mut IndexCrateVersion, features: &[(&str, &[&str])]) {
        for (name, values) in features {
            let values = values.iter().map(|v| parse_feature_value(v)).collect();
            ver.features.insert(name.to_string(), values);
        }
    }

    /// The shape of `zip` with `bzip2-rs`: `dep/feature` also turns on the
    /// feature named `dep` with all that it lists, but `dep?/feature` does not.
    #[test]
    fn test_strong_dep_feature_turns_on_the_feature_of_that_name() {
        for (value, more) in [("bzip2/rs", true), ("bzip2?/rs", false)] {
            let mut index = crates_io_index();
            let mut zip = mk_ver("zip", "1.0.0");
            zip.deps = vec![mk_opt("bzip2", "^1"), mk_opt("helper", "^1")];
            mk_features(
                &mut zip,
                &[("bzip2", &["dep:bzip2", "dep:helper"]), ("rs", &[value])],
            );
            index.insert(zip);
            let mut bzip2 = mk_ver("bzip2", "1.0.0");
            mk_features(&mut bzip2, &[("rs", &[])]);
            index.insert(bzip2);
            index.insert(mk_ver("helper", "1.0.0"));
            let out = generate(
                "resolve-strong-dep-feature",
                "[dependencies]\nzip = { version = \"1\", features = [\"rs\"] }",
                &mut index,
            )
            .expect("resolves");
            assert_eq!(locked(&out).contains(&"helper 1.0.0".to_string()), more);
        }
    }

    /// The shape of `atoi_simd`: `std` names a dev-dependency, which is no error.
    /// A version whose features name something unknown does not exist for Cargo.
    #[test]
    fn test_features_that_name_absent_dependencies() {
        let mut index = crates_io_index();
        let mut atoi = mk_ver("atoi_simd", "1.0.0");
        let mut dev = mk_dep("arrayvec", "^1");
        dev.kind = DepKind::Dev;
        atoi.deps.push(dev);
        mk_features(
            &mut atoi,
            &[("default", &["std"]), ("std", &["arrayvec/std"])],
        );
        index.insert(atoi);
        for (patch, value) in ["dep:nope", "nope/x", "nope", "real?/x"].iter().enumerate() {
            let mut bad = mk_ver("atoi_simd", &format!("1.1.{patch}"));
            bad.deps.push(mk_dep("real", "^1"));
            mk_features(&mut bad, &[("unused", &[value])]);
            index.insert(bad);
        }
        let out = generate(
            "resolve-absent-dep",
            "[dependencies]\natoi_simd = \"1\"",
            &mut index,
        )
        .expect("resolves");
        assert_eq!(locked(&out), ["app 0.1.0", "atoi_simd 1.0.0"]);

        let err = generate(
            "resolve-absent-member-dep",
            "[features]\nf = [\"dep:nope\"]",
            &mut index,
        )
        .expect_err("Cargo refuses the manifest");
        assert_eq!(err.code, "lock.unresolvable");
    }

    /// A feature that the newest version lacks leads to an older one, also when
    /// only a feature of the member that is off by default asks for it, directly
    /// or through another crate.
    #[test]
    fn test_missing_feature_picks_older_version() {
        for value in ["z/old", "through/f"] {
            let mut index = crates_io_index();
            index.insert(mk_ver("z", "1.1.0"));
            let mut z = mk_ver("z", "1.0.0");
            mk_features(&mut z, &[("old", &[])]);
            index.insert(z);
            let mut through = mk_ver("through", "1.0.0");
            through.deps.push(mk_dep("z", "^1"));
            mk_features(&mut through, &[("f", &["z/old"])]);
            index.insert(through);
            let out = generate(
                "resolve-missing-feature",
                &format!(
                    "[dependencies]\nz = \"1\"\nthrough = \"1\"\n[features]\nf = [\"{value}\"]"
                ),
                &mut index,
            )
            .expect("resolves");
            assert_eq!(locked(&out), ["app 0.1.0", "through 1.0.0", "z 1.0.0"]);
        }
    }

    /// A path package outside the workspace is locked only if something needs it.
    #[test]
    fn test_inactive_optional_path_dep_is_not_locked() {
        let package = |name: &str, rest: &str| {
            format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{rest}")
        };
        for (features, want) in [("", vec!["app", "ext"]), ("on", vec!["app", "ext", "opt"])] {
            let dir = xqua_test_support::scratch(&format!("resolve-optional-path-{features}"));
            let request = if features.is_empty() {
                ""
            } else {
                ", features = [\"on\"]"
            };
            let app = package(
                "app",
                &format!("[dependencies]\next = {{ path = \"../ext\"{request} }}\n"),
            );
            let ext = package(
                "ext",
                "[dependencies]\nopt = { path = \"../opt\", optional = true }\n\
                 [features]\non = [\"dep:opt\"]\n",
            );
            let (ws, root_info, path_packages) = load_test_ws(
                &dir.join("app"),
                &app,
                &[
                    ("src/lib.rs", ""),
                    ("../ext/Cargo.toml", &ext),
                    ("../ext/src/lib.rs", ""),
                    ("../opt/Cargo.toml", &package("opt", "")),
                    ("../opt/src/lib.rs", ""),
                ],
            );
            let out = resolve(
                &ResolveRequest {
                    workspace: &ws,
                    root_info: &root_info,
                    path_packages,
                    existing_lock: None,
                    generate_fresh: true,
                    update_specs: Vec::new(),
                    precise: None,
                    msrv_cap: None,
                },
                &mut crates_io_index(),
            )
            .expect("resolves");
            let names: Vec<&str> = out.lock.packages.iter().map(|p| p.name.as_str()).collect();
            assert_eq!(names, want);
        }
    }

    /// `--update -p target` takes a newer version only if all others can stay.
    #[test]
    fn test_update_of_one_crate_keeps_the_others() {
        let mut index = crates_io_index();
        for (user, req) in [("1.0.0", "^1"), ("1.1.0", "=1.0.0")] {
            let mut ver = mk_ver("user", user);
            ver.deps.push(mk_dep("target", req));
            index.insert(ver);
            index.insert(mk_ver("below", user));
        }
        let target = |version: &str, below: &str| {
            let mut ver = mk_ver("target", version);
            ver.deps.push(mk_dep("below", below));
            ver
        };
        index.insert(target("1.0.0", "^1"));
        let deps = "[dependencies]\ntarget = \"1\"\nuser = \"1\"";
        let lock = generate("resolve-update-one", deps, &mut index).expect("lock");
        let all = ["app 0.1.0", "below 1.1.0", "target 1.0.0", "user 1.1.0"];
        assert_eq!(locked(&lock), all);

        index.insert(target("1.1.0", "=1.0.0"));
        let (ws, root_info, path_packages) = load_test_ws(
            &xqua_test_support::scratch("resolve-update-one-again"),
            &format!(
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{deps}\n"
            ),
            &[("src/lib.rs", "")],
        );
        let updated = resolve(
            &ResolveRequest {
                workspace: &ws,
                root_info: &root_info,
                path_packages,
                existing_lock: Some(&lock.lock),
                generate_fresh: false,
                update_specs: vec![UpdateSpec::parse("target").expect("spec")],
                precise: None,
                msrv_cap: None,
            },
            &mut index,
        )
        .expect("update");
        assert_eq!(locked(&updated), locked(&lock));
    }

    /// Two entries of one parent for one crate use the same version if they can.
    #[test]
    fn test_two_entries_for_one_crate_agree() {
        let mut index = crates_io_index();
        index.insert(mk_ver("twice", "2.0.0"));
        let mut old = mk_ver("twice", "1.0.0");
        mk_features(&mut old, &[("old", &[])]);
        index.insert(old);
        let out = generate(
            "resolve-two-entries",
            "[dependencies]\ntwice = \"*\"\n\
             [build-dependencies]\ntwice = { version = \"*\", features = [\"old\"] }",
            &mut index,
        )
        .expect("resolves");
        assert_eq!(locked(&out), ["app 0.1.0", "twice 1.0.0"]);
    }

    #[test]
    fn test_rejects_active_normal_dep_cycle() {
        let mut index = crates_io_index();
        let mut a = mk_ver("cyc_a", "1.0.0");
        a.deps.push(mk_dep("cyc_b", "^1.0"));
        index.insert(a);
        let mut b = mk_ver("cyc_b", "1.0.0");
        b.deps.push(mk_dep("cyc_a", "^1.0"));
        index.insert(b);

        let err = generate(
            "resolve-cycle-normal",
            "[dependencies]\ncyc_a = \"1\"",
            &mut index,
        )
        .expect_err("normal dep cycle must fail");
        assert_eq!(err.code, "lock.cycle");
    }

    #[test]
    fn test_allows_dev_dep_cycle() {
        let dir = xqua_test_support::scratch("resolve-cycle-dev");
        let (ws, root_info, path_packages) = load_test_ws(
            &dir,
            "[workspace]\nresolver = \"2\"\nmembers = [\"a\", \"b\"]\n",
            &[
                (
                    "a/Cargo.toml",
                    "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                     [dependencies]\nb = { path = \"../b\" }\n",
                ),
                ("a/src/lib.rs", ""),
                (
                    "b/Cargo.toml",
                    "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                     [dev-dependencies]\na = { path = \"../a\" }\n",
                ),
                ("b/src/lib.rs", ""),
            ],
        );
        let mut index = crates_io_index();
        let out = resolve(
            &ResolveRequest {
                workspace: &ws,
                root_info: &root_info,
                path_packages,
                existing_lock: None,
                generate_fresh: true,
                update_specs: Vec::new(),
                precise: None,
                msrv_cap: None,
            },
            &mut index,
        )
        .expect("dev-dep cycle must be allowed");
        assert_eq!(locked(&out), ["a 0.1.0", "b 0.1.0"]);
    }

    #[test]
    fn test_patch_crates_io_path_and_unused_and_registry_override() {
        let dir1 = xqua_test_support::scratch("patch-path-active");
        let (ws, root_info, path_packages) = load_test_ws(
            &dir1,
            "[workspace]\nresolver = \"2\"\nmembers = [\"app\"]\n[patch.crates-io]\nfoo = { path = \"local-foo\" }\n",
            &[
                (
                    "app/Cargo.toml",
                    "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nfoo = \"0.1\"\n",
                ),
                ("app/src/lib.rs", "pub fn f() -> u32 { foo::v() }\n"),
                (
                    "local-foo/Cargo.toml",
                    "[package]\nname = \"foo\"\nversion = \"0.1.9\"\nedition = \"2021\"\n",
                ),
                ("local-foo/src/lib.rs", "pub fn v() -> u32 { 9 }\n"),
            ],
        );
        let mut index = crates_io_index();
        let out = resolve(
            &ResolveRequest {
                workspace: &ws,
                root_info: &root_info,
                path_packages,
                existing_lock: None,
                generate_fresh: true,
                update_specs: Vec::new(),
                precise: None,
                msrv_cap: None,
            },
            &mut index,
        )
        .expect("path patch should resolve offline without index");
        assert_eq!(locked(&out), ["app 0.1.0", "foo 0.1.9"]);
        assert!(out.lock.patch_unused.is_empty());

        let dir2 = xqua_test_support::scratch("patch-path-unused-and-reg");
        let (ws2, root_info2, path_packages2) = load_test_ws(
            &dir2,
            "[workspace]\nresolver = \"2\"\nmembers = [\"app\"]\n[patch.crates-io]\nfoo = { path = \"local-foo\" }\nbar = \"=1.0.1\"\n",
            &[
                (
                    "app/Cargo.toml",
                    "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nbar = \"1\"\n",
                ),
                ("app/src/lib.rs", ""),
                (
                    "local-foo/Cargo.toml",
                    "[package]\nname = \"foo\"\nversion = \"0.1.9\"\nedition = \"2021\"\n",
                ),
                ("local-foo/src/lib.rs", ""),
            ],
        );
        let mut idx2 = crates_io_index();
        idx2.insert(mk_ver("bar", "1.0.2"));
        idx2.insert(mk_ver("bar", "1.0.1"));
        let out2 = resolve(
            &ResolveRequest {
                workspace: &ws2,
                root_info: &root_info2,
                path_packages: path_packages2,
                existing_lock: None,
                generate_fresh: true,
                update_specs: Vec::new(),
                precise: None,
                msrv_cap: None,
            },
            &mut idx2,
        )
        .expect("registry version patch + unused path patch");
        assert_eq!(locked(&out2), ["app 0.1.0", "bar 1.0.1"]);
        assert_eq!(out2.lock.patch_unused.len(), 1);
        assert_eq!(out2.lock.patch_unused[0].name, "foo");
        assert!(out2.lock.patch_unused[0].source.is_none());
    }
}
