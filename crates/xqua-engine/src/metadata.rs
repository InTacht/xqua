//! Native `xqua metadata` engine implementation (zero `cargo` execution).
//!
//! Supports lock-free `--no-deps` and vendor-backed resolved metadata with
//! Cargo V1-unified unfiltered feature resolution followed by `--filter-platform`
//! graph pruning.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use xqua_bridge::{
    BridgeContext, ConfigFile, PathPolicy, PlanInputs, PlanOptions, Purpose, TargetDirEnv,
    TargetDirRequest, resolve_target_dir, scan_bounded, scan_cargo_home,
};
use xqua_build::{IN_ACTION_ENV, default_env};
use xqua_cas::Cas;
use xqua_eco_rust::{
    HOST_TRIPLE, LockSource,
    build_manifest::{BuildDepKind, FeatureValue},
    cfg::Cfg,
    manifest::{self, Workspace},
    metadata::{
        CargoMetadataV1, DepKindInfo, MetadataPackage, MetadataResolve, NodeDep, ResolveNode,
        parse_path_package_metadata, parse_registry_package_metadata, parse_workspace_root_meta,
    },
};
use xqua_home::Home;
use xqua_os::{Error, Host, Result};

use crate::{
    features::{self, Request},
    graph::{Package, PlatformFilter, RegistryPkg, dep_extern_name},
    plan::{canon_simplified, match_lock_dep, probe_cfg},
};

/// Resolution mode for [`run_metadata`].
#[derive(Clone, Debug)]
pub enum MetadataMode {
    /// `--no-deps`: parse workspace members only; `resolve: null`; zero locks,
    /// zero `Cargo.lock`, zero `rustc` probes, zero vendor dir.
    NoDeps,
    /// Full resolution: load `Cargo.lock`, verify/materialize vendor dir (rank 21),
    /// resolve transitive path and registry packages, optionally filter by target
    /// triples, and emit `resolve`.
    Resolved {
        filter_platforms: Vec<String>,
        features: Vec<String>,
        all_features: bool,
        no_default_features: bool,
    },
}

/// Options for [`run_metadata`].
#[derive(Clone, Debug)]
pub struct MetadataOptions {
    pub manifest_path: Option<PathBuf>,
    pub caller_cwd: PathBuf,
    pub mode: MetadataMode,
}

/// Execute native `xqua metadata` with zero `cargo` invocation.
pub fn run_metadata(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    ctx: &BridgeContext,
    opts: &MetadataOptions,
) -> Result<CargoMetadataV1> {
    let canon_ctx_root = host
        .fs
        .canonicalize(&ctx.root)
        .map(xqua_os::simplify_windows_verbatim)
        .map_err(|e| {
            Error::operational(
                "conformance.external_path_dependency",
                format!("{} cannot be resolved: {e}", ctx.root.display()),
            )
        })?;
    let path_policy = PathPolicy::for_native(ctx);
    let in_session_or_gate = ctx.session.is_some() || ctx.purpose == Purpose::Gate;
    let effective_cwd = match ctx.purpose {
        Purpose::Gate => canon_ctx_root.clone(),
        Purpose::Dev => opts.caller_cwd.clone(),
    };
    let containment_ceiling =
        (path_policy == PathPolicy::ContainmentRoot).then_some(canon_ctx_root.as_path());

    let validated_manifest_path = if let Some(raw) = &opts.manifest_path {
        let resolved_mp = manifest::resolve_manifest_path(host, &effective_cwd, raw)?;
        let canon_mp = host
            .fs
            .canonicalize(&resolved_mp)
            .map(xqua_os::simplify_windows_verbatim)
            .map_err(|e| {
                Error::operational(
                    "conformance.external_path_dependency",
                    format!("{} cannot be resolved: {e}", resolved_mp.display()),
                )
            })?;
        if path_policy == PathPolicy::ContainmentRoot && !canon_mp.starts_with(&canon_ctx_root) {
            return Err(Error::operational(
                "conformance.external_path_dependency",
                format!(
                    "manifest path {} is outside containment root {}",
                    canon_mp.display(),
                    canon_ctx_root.display()
                ),
            ));
        }
        Some(canon_mp)
    } else {
        None
    };

    let (discover_start, config_scan_dir) = if let Some(mp) = &validated_manifest_path {
        let dir = mp.parent().unwrap_or(mp).to_path_buf();
        (mp.clone(), dir)
    } else {
        (effective_cwd.clone(), effective_cwd.clone())
    };

    let caller_env = collect_caller_env(ctx.purpose);

    match &opts.mode {
        MetadataMode::NoDeps => run_no_deps(
            host,
            home,
            ctx,
            &canon_ctx_root,
            path_policy,
            in_session_or_gate,
            &effective_cwd,
            containment_ceiling,
            &discover_start,
            &config_scan_dir,
            &caller_env,
        ),
        MetadataMode::Resolved {
            filter_platforms,
            features,
            all_features,
            no_default_features,
        } => {
            if std::env::var_os(IN_ACTION_ENV).is_some() {
                return Err(Error::operational(
                    "conformance.nested_metadata",
                    format!(
                        "{IN_ACTION_ENV} is set: resolved `xqua metadata` never runs inside another xqua action"
                    ),
                ));
            }
            let unique_platforms = validate_and_dedup_platforms(filter_platforms)?;
            run_resolved(
                host,
                home,
                cas,
                ctx,
                &canon_ctx_root,
                path_policy,
                in_session_or_gate,
                &effective_cwd,
                containment_ceiling,
                validated_manifest_path,
                &discover_start,
                &caller_env,
                &unique_platforms,
                features,
                *all_features,
                *no_default_features,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_no_deps(
    host: &Host<'_>,
    home: &Home,
    ctx: &BridgeContext,
    canon_ctx_root: &Path,
    path_policy: PathPolicy,
    in_session_or_gate: bool,
    effective_cwd: &Path,
    containment_ceiling: Option<&Path>,
    discover_start: &Path,
    config_scan_dir: &Path,
    caller_env: &BTreeMap<String, String>,
) -> Result<CargoMetadataV1> {
    let (raw_ws_root, _) =
        manifest::discover_root_bounded(host, Some(discover_start), containment_ceiling)
            .map_err(map_manifest_refusal)?;
    let workspace_root = canon_simplified(host, &raw_ws_root);
    let root_manifest = workspace_root.join("Cargo.toml");
    let workspace = manifest::load_workspace_bounded(host, &root_manifest, true)
        .map_err(map_manifest_refusal)?;
    check_workspace_containment(host, canon_ctx_root, &workspace, path_policy)?;

    let root_meta = parse_workspace_root_meta(host, &root_manifest)?;
    let cargo_home = resolve_cargo_home(ctx.purpose, caller_env);
    let configs = scan_bounded(
        host,
        config_scan_dir,
        containment_ceiling,
        cargo_home.as_deref(),
    )?;
    let target_directory = resolve_target_directory_string(
        host,
        ctx,
        home,
        path_policy,
        in_session_or_gate,
        effective_cwd,
        &workspace_root,
        &configs,
        caller_env,
    )?;

    let mut packages = Vec::with_capacity(workspace.members.len());
    let mut member_dirs = Vec::with_capacity(workspace.members.len());
    for member in &workspace.members {
        let canon_dir = canon_simplified(host, &member.dir);
        let (meta_pkg, _) =
            parse_path_package_metadata(host, &canon_dir.join("Cargo.toml"), Some(&root_manifest))
                .map_err(map_manifest_refusal)?;
        member_dirs.push(canon_dir);
        packages.push(meta_pkg);
    }

    let focused_idx = find_focused_member(host, discover_start, &workspace_root, &member_dirs);
    let member_ids: Vec<String> = packages.iter().map(|p| p.id.clone()).collect();
    let workspace_default_members = compute_default_members(
        host,
        &workspace_root,
        &member_dirs,
        &member_ids,
        root_meta.has_root_package,
        root_meta.default_members.as_deref(),
        focused_idx,
    );

    let mut workspace_members = member_ids;
    workspace_members.sort();
    let mut workspace_default_members = workspace_default_members;
    workspace_default_members.sort();
    packages.sort_by(|a, b| a.id.cmp(&b.id));

    Ok(CargoMetadataV1 {
        packages,
        workspace_members,
        workspace_default_members,
        resolve: None,
        target_directory: target_directory.clone(),
        build_directory: target_directory,
        version: 1,
        workspace_root: workspace_root.to_string_lossy().into_owned(),
        metadata: root_meta.workspace_metadata,
    })
}

#[allow(clippy::too_many_arguments)]
fn run_resolved(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    ctx: &BridgeContext,
    _canon_ctx_root: &Path,
    path_policy: PathPolicy,
    in_session_or_gate: bool,
    effective_cwd: &Path,
    containment_ceiling: Option<&Path>,
    validated_manifest_path: Option<PathBuf>,
    discover_start: &Path,
    caller_env: &BTreeMap<String, String>,
    filter_platforms: &[String],
    cli_features: &[String],
    all_features: bool,
    no_default_features: bool,
) -> Result<CargoMetadataV1> {
    let options = PlanOptions {
        manifest_path: validated_manifest_path,
        path_policy,
        caller_cwd: Some(effective_cwd.to_path_buf()),
    };
    let mut inputs = xqua_bridge::plan_inputs_with_options(host, home, cas, ctx, None, &options)?;

    if ctx.purpose == Purpose::Dev
        && let Some(cargo_home) = resolve_cargo_home(ctx.purpose, caller_env)
    {
        let home_configs: Vec<ConfigFile> = scan_cargo_home(host, &cargo_home)?
            .into_iter()
            .filter(|cfg| !inputs.configs.iter().any(|seen| seen.path == cfg.path))
            .collect();
        if !home_configs.is_empty() {
            inputs.configs.extend(home_configs);
            inputs.configs.sort_by(|a, b| a.path.cmp(&b.path));
        }
    }

    let target_directory = resolve_target_directory_string(
        host,
        ctx,
        home,
        path_policy,
        in_session_or_gate,
        effective_cwd,
        &inputs.workspace_root,
        &inputs.configs,
        caller_env,
    )?;

    let root_meta = parse_workspace_root_meta(host, &inputs.workspace.manifest_path)?;

    let mut vendor_notes = Vec::new();
    let vendor =
        xqua_bridge::hold_vendor(host, home, cas, &inputs, ctx.purpose, &mut vendor_notes)?;

    let mut platform_cfgs: Vec<(String, Vec<Cfg>)> = Vec::with_capacity(filter_platforms.len());
    for triple in filter_platforms {
        let (cfgs, _) = probe_cfg(
            host,
            home,
            &inputs.toolchain,
            &inputs.workspace_root,
            Some(triple),
        )?;
        platform_cfgs.push((triple.clone(), cfgs));
    }

    let (packages, meta_pkgs, member_indices) =
        load_metadata_packages(host, &inputs, containment_ceiling)?;
    vendor
        .finish(host, home, &inputs.vendor_id)
        .map_err(|e| Error::operational(e.code, e.message))?;

    let member_dirs: Vec<PathBuf> = member_indices
        .iter()
        .map(|&idx| canon_simplified(host, &packages[idx].manifest.dir))
        .collect();
    let member_ids: Vec<String> = member_indices
        .iter()
        .map(|&idx| meta_pkgs[idx].id.clone())
        .collect();
    let focused_member_pos =
        find_focused_member(host, discover_start, &inputs.workspace_root, &member_dirs);
    let workspace_default_members = compute_default_members(
        host,
        &inputs.workspace_root,
        &member_dirs,
        &member_ids,
        root_meta.has_root_package,
        root_meta.default_members.as_deref(),
        focused_member_pos,
    );

    let resolve_root = if let Some(pos) = focused_member_pos {
        Some(member_ids[pos].clone())
    } else if root_meta.has_root_package {
        let ws_canon = canon_simplified(host, &inputs.workspace_root);
        member_dirs
            .iter()
            .position(|dir| dir == &ws_canon)
            .map(|pos| member_ids[pos].clone())
    } else {
        None
    };

    let requests = build_metadata_requests(
        &packages,
        &member_indices,
        cli_features,
        all_features,
        no_default_features,
    )?;
    let feature_map = features::resolve_v1_unfiltered(&packages, &requests, true)?;

    let prune_filter = if platform_cfgs.is_empty() {
        PlatformFilter::All
    } else {
        PlatformFilter::Targets {
            host_triple: HOST_TRIPLE,
            host_cfgs: &[],
            targets: &platform_cfgs,
        }
    };

    let surviving = if platform_cfgs.is_empty() {
        feature_map.reached_packages()
    } else {
        let mut reached = BTreeSet::new();
        let mut queue = Vec::new();
        for &idx in &member_indices {
            if reached.insert(idx) {
                queue.push(idx);
            }
        }
        while let Some(pkg_idx) = queue.pop() {
            for dep in 0..packages[pkg_idx].manifest.deps.len() {
                if !feature_map.dep_active_in_either(&packages, pkg_idx, dep, &PlatformFilter::All)
                    || !packages[pkg_idx].dep_platform_ok_with(dep, false, &prune_filter)
                {
                    continue;
                }
                if let Some(target_pkg) = packages[pkg_idx].dep_pkgs[dep]
                    && reached.insert(target_pkg)
                {
                    queue.push(target_pkg);
                }
            }
        }
        reached
    };

    let mut out_packages = Vec::with_capacity(surviving.len());
    let mut nodes = Vec::with_capacity(surviving.len());
    for &pkg_idx in &surviving {
        out_packages.push(meta_pkgs[pkg_idx].clone());
        let mut dep_ids = BTreeSet::new();
        let mut grouped_deps: BTreeMap<(String, String), BTreeSet<DepKindInfo>> = BTreeMap::new();
        for dep in 0..packages[pkg_idx].manifest.deps.len() {
            if !feature_map.dep_active_in_either(&packages, pkg_idx, dep, &PlatformFilter::All)
                || !packages[pkg_idx].dep_platform_ok_with(dep, false, &prune_filter)
            {
                continue;
            }
            let Some(target_pkg) = packages[pkg_idx].dep_pkgs[dep] else {
                continue;
            };
            let target_id = meta_pkgs[target_pkg].id.clone();
            dep_ids.insert(target_id.clone());
            let extern_name = dep_extern_name(&packages, pkg_idx, dep, target_pkg);
            let meta_dep = &meta_pkgs[pkg_idx].dependencies[dep];
            grouped_deps
                .entry((target_id, extern_name))
                .or_default()
                .insert(DepKindInfo {
                    kind: meta_dep.kind.clone(),
                    target: meta_dep.target.clone(),
                });
        }
        let deps = grouped_deps
            .into_iter()
            .map(|((pkg, name), kinds)| NodeDep {
                name,
                pkg,
                dep_kinds: kinds.into_iter().collect(),
            })
            .collect();
        nodes.push(ResolveNode {
            id: meta_pkgs[pkg_idx].id.clone(),
            dependencies: dep_ids.into_iter().collect(),
            deps,
            features: feature_map.union_features(pkg_idx),
        });
    }

    out_packages.sort_by(|a, b| a.id.cmp(&b.id));
    nodes.sort_by(|a, b| a.id.cmp(&b.id));
    let mut workspace_members = member_ids;
    workspace_members.sort();
    let mut workspace_default_members = workspace_default_members;
    workspace_default_members.sort();

    Ok(CargoMetadataV1 {
        packages: out_packages,
        workspace_members,
        workspace_default_members,
        resolve: Some(MetadataResolve {
            nodes,
            root: resolve_root,
        }),
        target_directory: target_directory.clone(),
        build_directory: target_directory,
        version: 1,
        workspace_root: inputs.workspace_root.to_string_lossy().into_owned(),
        metadata: root_meta.workspace_metadata,
    })
}

fn collect_caller_env(purpose: Purpose) -> BTreeMap<String, String> {
    let mut caller_env = BTreeMap::new();
    if purpose == Purpose::Dev {
        for (name, value) in std::env::vars_os() {
            if let (Ok(name), Ok(value)) = (name.into_string(), value.into_string()) {
                xqua_os::env_upsert(&mut caller_env, &name, value);
            }
        }
    }
    caller_env
}

fn resolve_cargo_home(purpose: Purpose, caller_env: &BTreeMap<String, String>) -> Option<PathBuf> {
    if purpose == Purpose::Gate {
        return None;
    }
    let defaults = default_env(&BTreeMap::new());
    xqua_os::env_get(caller_env, "CARGO_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            xqua_os::env_get(&defaults, "HOME")
                .filter(|h| !h.is_empty())
                .or_else(|| {
                    cfg!(windows)
                        .then(|| xqua_os::env_get(&defaults, "USERPROFILE"))
                        .flatten()
                        .filter(|h| !h.is_empty())
                })
                .map(|h| Path::new(h).join(".cargo"))
        })
}

#[allow(clippy::too_many_arguments)]
fn resolve_target_directory_string(
    host: &Host<'_>,
    ctx: &BridgeContext,
    home: &Home,
    path_policy: PathPolicy,
    in_session_or_gate: bool,
    effective_cwd: &Path,
    workspace_root: &Path,
    configs: &[ConfigFile],
    caller_env: &BTreeMap<String, String>,
) -> Result<String> {
    let resolved = resolve_target_dir(
        host,
        &TargetDirRequest {
            cli_target_dir: None,
            env: TargetDirEnv::for_purpose(ctx.purpose, caller_env),
            configs,
            caller_cwd: effective_cwd,
            workspace_root,
            ctx_root: &ctx.root,
            home_root: home.root(),
            policy: path_policy,
            in_session_or_gate,
        },
    )?;
    Ok(resolved.path().to_string_lossy().into_owned())
}

fn check_workspace_containment(
    host: &Host<'_>,
    canon_ctx_root: &Path,
    workspace: &Workspace,
    policy: PathPolicy,
) -> Result<()> {
    if policy != PathPolicy::ContainmentRoot {
        return Ok(());
    }
    let ws_root = canon_simplified(host, &workspace.root);
    if !ws_root.starts_with(canon_ctx_root) {
        return Err(Error::operational(
            "conformance.external_path_dependency",
            format!(
                "the workspace root {} is outside {}",
                ws_root.display(),
                canon_ctx_root.display()
            ),
        ));
    }
    for member in &workspace.members {
        let dir = canon_simplified(host, &member.dir);
        if !dir.starts_with(canon_ctx_root) {
            return Err(Error::operational(
                "conformance.external_path_dependency",
                format!(
                    "{} at {} is outside containment root {}",
                    member.name,
                    dir.display(),
                    canon_ctx_root.display()
                ),
            ));
        }
    }
    Ok(())
}

fn validate_and_dedup_platforms(platforms: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(platforms.len());
    let mut seen = BTreeSet::new();
    for triple in platforms {
        let valid = !triple.is_empty()
            && !triple.starts_with('-')
            && !triple.contains('/')
            && !triple.contains('\\')
            && !triple.contains("..")
            && !triple.ends_with(".json")
            && triple
                .bytes()
                .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'));
        if !valid {
            return Err(Error::usage(
                "metadata.bad_platform",
                format!("invalid --filter-platform target triple `{triple}`"),
            ));
        }
        if seen.insert(triple.clone()) {
            out.push(triple.clone());
        }
    }
    Ok(out)
}

fn find_focused_member(
    host: &Host<'_>,
    discover_start: &Path,
    workspace_root: &Path,
    member_dirs: &[PathBuf],
) -> Option<usize> {
    let ws_canon = canon_simplified(host, workspace_root);
    let start_dir = if discover_start
        .file_name()
        .is_some_and(|n| n == "Cargo.toml")
    {
        discover_start.parent().unwrap_or(discover_start)
    } else {
        discover_start
    };
    let mut cur = canon_simplified(host, start_dir);
    if !cur.starts_with(&ws_canon) {
        return None;
    }
    loop {
        if cur == ws_canon {
            return None;
        }
        if host
            .fs
            .is_regular_file(&cur.join("Cargo.toml"))
            .unwrap_or(false)
        {
            return member_dirs.iter().position(|dir| dir == &cur);
        }
        if !cur.pop() {
            return None;
        }
    }
}

fn compute_default_members(
    host: &Host<'_>,
    workspace_root: &Path,
    member_dirs: &[PathBuf],
    member_ids: &[String],
    has_root_package: bool,
    default_members: Option<&[PathBuf]>,
    focused_member_pos: Option<usize>,
) -> Vec<String> {
    if let Some(pos) = focused_member_pos {
        return vec![member_ids[pos].clone()];
    }
    if let Some(defaults) = default_members {
        let canon_defaults: Vec<PathBuf> =
            defaults.iter().map(|d| canon_simplified(host, d)).collect();
        return member_dirs
            .iter()
            .zip(member_ids.iter())
            .filter(|(dir, _)| canon_defaults.contains(dir))
            .map(|(_, id)| id.clone())
            .collect();
    }
    if has_root_package {
        let ws_canon = canon_simplified(host, workspace_root);
        if let Some(pos) = member_dirs.iter().position(|dir| dir == &ws_canon) {
            return vec![member_ids[pos].clone()];
        }
    }
    member_ids.to_vec()
}

fn build_metadata_requests(
    packages: &[Package],
    member_indices: &[usize],
    cli_features: &[String],
    all_features: bool,
    no_default_features: bool,
) -> Result<Vec<(usize, Request)>> {
    let mut requests: Vec<(usize, Request)> = member_indices
        .iter()
        .map(|&pkg| {
            (
                pkg,
                Request {
                    features: Vec::new(),
                    default: !no_default_features,
                    all: all_features,
                },
            )
        })
        .collect();

    let mut tokens = Vec::new();
    for raw in cli_features {
        for part in raw.split([',', ' ']).filter(|s| !s.is_empty()) {
            tokens.push(part);
        }
    }

    let member_names: BTreeSet<&str> = member_indices
        .iter()
        .map(|&idx| packages[idx].manifest.name.as_str())
        .collect();

    for token in tokens {
        let value = features::parse_feature(token);
        let mut found = false;
        for (pkg, request) in &mut requests {
            let manifest = &packages[*pkg].manifest;
            let declares = |name: &str| {
                manifest.features.contains_key(name)
                    || features::is_implicit_optional_feature(manifest, name)
            };
            let taken = match &value {
                FeatureValue::Feature(name) if declares(name) => Some(value.clone()),
                FeatureValue::DepFeature { dep, feature, .. }
                    if member_names.contains(dep.as_str()) =>
                {
                    if *dep == manifest.name && declares(feature) {
                        Some(FeatureValue::Feature(feature.clone()))
                    } else {
                        None
                    }
                }
                FeatureValue::DepFeature { dep, .. }
                    if manifest.deps.iter().any(|entry| &entry.name == dep) =>
                {
                    Some(value.clone())
                }
                FeatureValue::Dep(dep)
                    if manifest.deps.iter().any(|entry| {
                        entry.optional && entry.kind != BuildDepKind::Dev && &entry.name == dep
                    }) =>
                {
                    Some(value.clone())
                }
                _ => None,
            };
            if let Some(taken) = taken {
                found = true;
                request.features.push(taken);
            }
        }
        if !found {
            return Err(Error::operational(
                "build.feature_unknown",
                format!("none of the workspace packages contains feature `{token}`"),
            ));
        }
    }

    Ok(requests)
}

fn load_metadata_packages(
    host: &Host<'_>,
    inputs: &PlanInputs,
    containment_ceiling: Option<&Path>,
) -> Result<(Vec<Package>, Vec<MetadataPackage>, Vec<usize>)> {
    let lock = &inputs.lock;
    let ws_root = canon_simplified(host, &inputs.workspace_root);
    let mut by_lock: BTreeMap<usize, usize> = BTreeMap::new();
    let mut packages: Vec<Package> = Vec::new();
    let mut meta_pkgs: Vec<MetadataPackage> = Vec::new();
    let mut lock_of: Vec<usize> = Vec::new();
    let mut queue: Vec<usize> = Vec::new();
    let mut member_indices: Vec<usize> = Vec::new();
    let member_dirs: BTreeSet<PathBuf> = inputs
        .workspace
        .members
        .iter()
        .map(|member| canon_simplified(host, &member.dir))
        .collect();
    let mut ext_ws_manifests: BTreeMap<PathBuf, (PathBuf, PathBuf)> = BTreeMap::new();

    let mut load = |lidx: usize, path_dir: Option<&Path>| -> Result<(Package, MetadataPackage)> {
        let entry = &lock.packages[lidx];
        let (meta_pkg, manifest, registry, source_text, member, ext_ws_root) = match &entry.source {
            None => {
                let dir = path_dir.ok_or_else(|| {
                    Error::operational(
                        "conformance.lock_mismatch",
                        format!("path package `{}` has no known directory", entry.name),
                    )
                })?;
                let canon_dir = canon_simplified(host, dir);
                let is_member = member_dirs.contains(&canon_dir);
                let (meta_pkg, manifest, ext_ws_root) = if is_member {
                    let (mp, bm) = parse_path_package_metadata(
                        host,
                        &canon_dir.join("Cargo.toml"),
                        Some(&inputs.workspace.manifest_path),
                    )
                    .map_err(map_manifest_refusal)?;
                    (mp, bm, None)
                } else {
                    let (ext_root, ext_manifest) = match ext_ws_manifests.get(&canon_dir) {
                        Some(pair) => pair.clone(),
                        None => {
                            let (raw_root, raw_manifest) = manifest::discover_root_bounded(
                                host,
                                Some(&canon_dir),
                                containment_ceiling,
                            )
                            .map_err(map_manifest_refusal)?;
                            let pair = (canon_simplified(host, &raw_root), raw_manifest);
                            ext_ws_manifests.insert(canon_dir.clone(), pair.clone());
                            pair
                        }
                    };
                    let (mp, bm) = parse_path_package_metadata(
                        host,
                        &canon_dir.join("Cargo.toml"),
                        Some(&ext_manifest),
                    )
                    .map_err(map_manifest_refusal)?;
                    (mp, bm, Some(ext_root))
                };
                let rel = if let Ok(rel) = canon_dir.strip_prefix(&ws_root) {
                    rel.to_string_lossy().into_owned()
                } else if let Some(rel) =
                    xqua_eco_rust::build_manifest::relative_to(&ws_root, &canon_dir)
                {
                    rel.to_string_lossy().replace('\\', "/")
                } else {
                    canon_dir.to_string_lossy().into_owned()
                };
                (
                    meta_pkg,
                    manifest,
                    None,
                    format!("path:{rel}"),
                    is_member,
                    ext_ws_root,
                )
            }
            Some(LockSource::Registry { .. } | LockSource::Sparse { .. }) => {
                let dir = inputs
                    .vendor_dir
                    .join(format!("{}-{}", entry.name, entry.version));
                let (meta_pkg, manifest) =
                    parse_registry_package_metadata(host, &dir.join("Cargo.toml"))
                        .map_err(map_manifest_refusal)?;
                let tree = inputs
                    .trees
                    .iter()
                    .find(|tree| {
                        tree.name == entry.name && tree.version == entry.version.to_string()
                    })
                    .map(|tree| tree.tree.as_str().to_string())
                    .ok_or_else(|| {
                        Error::operational(
                            "conformance.sources_missing",
                            format!(
                                "{} {} is not fetched; run xqua fetch",
                                entry.name, entry.version
                            ),
                        )
                    })?;
                let source = entry
                    .source
                    .as_ref()
                    .map(|s| s.url().to_string())
                    .unwrap_or_default();
                (
                    meta_pkg,
                    manifest,
                    Some(RegistryPkg { dir, tree }),
                    source,
                    false,
                    None,
                )
            }
            Some(LockSource::Git { .. }) => {
                return Err(Error::operational(
                    "conformance.git_dependency",
                    format!("`{}` is a git package; use --via cargo", entry.name),
                ));
            }
        };
        let count = manifest.deps.len();
        let pkg = Package {
            manifest,
            member,
            registry,
            ext_ws_root,
            dep_pkgs: vec![None; count],
            dep_platform_ok_target: vec![true; count],
            dep_platform_ok_host: vec![true; count],
            source_text,
        };
        Ok((pkg, meta_pkg))
    };

    for member in &inputs.workspace.members {
        let lidx = lock
            .packages
            .iter()
            .position(|p| {
                p.name == member.name && p.source.is_none() && p.version == member.version
            })
            .ok_or_else(|| {
                Error::operational(
                    "conformance.lock_mismatch",
                    format!("member `{}` is not in Cargo.lock", member.name),
                )
            })?;
        let (pkg, meta_pkg) = load(lidx, Some(&member.dir))?;
        let idx = packages.len();
        by_lock.insert(lidx, idx);
        lock_of.push(lidx);
        queue.push(idx);
        member_indices.push(idx);
        packages.push(pkg);
        meta_pkgs.push(meta_pkg);
    }

    while let Some(p) = queue.pop() {
        let lidx = lock_of[p];
        let lock_deps = &lock.packages[lidx].dependencies;
        let allow_dev = packages[p].member;
        for index in 0..packages[p].manifest.deps.len() {
            let entry = packages[p].manifest.deps[index].clone();
            if entry.kind == BuildDepKind::Dev && !allow_dev {
                continue;
            }
            let Some(dep_lidx) =
                match_lock_dep(lock, lock_deps, &packages[p].manifest.name, &entry)?
            else {
                continue;
            };
            let dep = match by_lock.get(&dep_lidx) {
                Some(&dep) => dep,
                None => {
                    let (pkg, meta_pkg) = load(dep_lidx, entry.path.as_deref())?;
                    let id = packages.len();
                    by_lock.insert(dep_lidx, id);
                    lock_of.push(dep_lidx);
                    queue.push(id);
                    packages.push(pkg);
                    meta_pkgs.push(meta_pkg);
                    id
                }
            };
            packages[p].dep_pkgs[index] = Some(dep);
        }
    }

    Ok((packages, meta_pkgs, member_indices))
}

fn map_manifest_refusal(error: Error) -> Error {
    let code = match error.code.as_str() {
        "lock.git_source_unsupported" => "conformance.git_dependency",
        "manifest.patch_unsupported" => "conformance.patch",
        "manifest.replace_unsupported" | "lock.replace_unsupported" => "conformance.replace",
        "lock.registry_unsupported" => "conformance.alternate_registry",
        _ => return error,
    };
    Error::operational(
        code,
        format!("{} (refused by native metadata)", error.message),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_and_dedup_platforms() {
        let deduped = validate_and_dedup_platforms(&[
            "aarch64-apple-darwin".to_string(),
            "x86_64-unknown-linux-gnu".to_string(),
            "aarch64-apple-darwin".to_string(),
        ])
        .unwrap();
        assert_eq!(
            deduped,
            ["aarch64-apple-darwin", "x86_64-unknown-linux-gnu"]
        );

        for bad in ["", "-bad", "a/b", "a\\b", "../a", "foo.json", "bad$char"] {
            let err = validate_and_dedup_platforms(&[bad.to_string()]).unwrap_err();
            assert_eq!(err.code, "metadata.bad_platform", "{bad}");
            assert_eq!(err.exit, 1);
        }
    }

    #[test]
    fn test_run_metadata_no_deps_member_focus_and_config_target_dir() {
        let dir = xqua_test_support::scratch("engine-meta-nodeps");
        let ws = dir.join("ws");
        std::fs::create_dir_all(ws.join("crates/app/.cargo")).unwrap();
        std::fs::create_dir_all(ws.join("crates/app/src")).unwrap();
        std::fs::create_dir_all(ws.join("crates/lib-a/src")).unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/app\", \"crates/lib-a\"]\ndefault-members = [\"crates/lib-a\"]\n[workspace.metadata.custom]\nflag = true\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("crates/app/Cargo.toml"),
            "[package]\nname = \"my-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[package.metadata.flow]\nrole = \"host\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("crates/app/src/main.rs"), "fn main() {}\n").unwrap();
        std::fs::write(
            ws.join("crates/app/.cargo/config.toml"),
            "[build]\ntarget-dir = \"../../target\"\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("crates/lib-a/Cargo.toml"),
            "[package]\nname = \"lib-a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("crates/lib-a/src/lib.rs"), "").unwrap();

        let host = Host::real();
        let home_dir = dir.join("absent-home");
        let env = xqua_home::MapEnv::new().with_var("XQUA_HOME", home_dir.to_str().unwrap());
        let home = Home::resolve(&env, &host).unwrap();
        let cas = Cas::new(&home, &host);
        let ctx = BridgeContext {
            root: ws.clone(),
            cwd_rel: xqua_build::RelPath::parse(".").unwrap(),
            checkout_id: "0".repeat(32),
            session: None,
            purpose: Purpose::Dev,
        };

        let meta = run_metadata(
            &host,
            &home,
            &cas,
            &ctx,
            &MetadataOptions {
                manifest_path: Some(PathBuf::from("crates/app/Cargo.toml")),
                caller_cwd: ws.clone(),
                mode: MetadataMode::NoDeps,
            },
        )
        .unwrap();

        assert_eq!(meta.version, 1);
        assert!(meta.resolve.is_none());
        assert_eq!(meta.workspace_members.len(), 2);
        assert_eq!(meta.workspace_default_members.len(), 1);
        assert!(meta.workspace_default_members[0].ends_with("#my-app@0.1.0"));
        assert_eq!(
            PathBuf::from(&meta.target_directory),
            crate::plan::canon_simplified(&host, &ws).join("target")
        );
        assert_eq!(meta.build_directory, meta.target_directory);
        assert_eq!(meta.metadata["custom"]["flag"], true);
        let app_pkg = meta.packages.iter().find(|p| p.name == "my-app").unwrap();
        assert_eq!(app_pkg.metadata["flow"]["role"], "host");
        assert!(!home_dir.exists());
    }
}
