//! Test-only package fixtures: manifests written under a scratch dir, parsed
//! with the real build manifest parser, dependency entries wired to the loaded
//! package of the same name.

use std::path::{Path, PathBuf};

use xqua_eco_rust::build_manifest::{Profiles, parse_build_manifest};
use xqua_os::Host;

use crate::{
    EngineArgs, Mode,
    features::{self, FeatureMap, Request},
    graph::{self, BuildInputs, Package, RegistryPkg, UnitGraph},
    parse_engine_argv,
    profile::ProfileName,
};

pub(crate) const TOOLCHAIN: &str = "toolchain-test";

/// A set of packages under one scratch dir.
pub(crate) struct Kit {
    pub(crate) root: PathBuf,
    specs: Vec<(PathBuf, bool)>,
}

impl Kit {
    pub(crate) fn new(tag: &str) -> Self {
        Kit {
            root: xqua_test_support::scratch(&format!("engine-{tag}")),
            specs: Vec::new(),
        }
    }

    /// Package `name` 0.1.0, edition 2021, with `body` after the `[package]`
    /// header. `files` default to an empty `src/lib.rs`.
    pub(crate) fn pkg(
        &mut self,
        name: &str,
        member: bool,
        body: &str,
        files: &[(&str, &str)],
    ) -> &mut Self {
        self.pkg_edition(name, "2021", member, body, files)
    }

    /// Package `name` 0.1.0 with an explicit Rust `edition`.
    pub(crate) fn pkg_edition(
        &mut self,
        name: &str,
        edition: &str,
        member: bool,
        body: &str,
        files: &[(&str, &str)],
    ) -> &mut Self {
        let dir = self.root.join(name);
        let write = |rel: &str, text: &str| {
            let path = dir.join(rel);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
            std::fs::write(path, text).expect("write");
        };
        write(
            "Cargo.toml",
            &format!(
                "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"{edition}\"\n{body}"
            ),
        );
        if files.is_empty() {
            write("src/lib.rs", "");
        }
        for (rel, text) in files {
            write(rel, text);
        }
        self.specs.push((dir, member));
        self
    }

    /// Parse every package and wire its dependency entries by package name.
    pub(crate) fn load(&self) -> Vec<Package> {
        let host = Host::real();
        let mut packages: Vec<Package> = self
            .specs
            .iter()
            .map(|(dir, member)| {
                let manifest =
                    parse_build_manifest(&host, &dir.join("Cargo.toml"), None).expect("manifest");
                let count = manifest.deps.len();
                Package {
                    source_text: format!("path:{}", manifest.name),
                    manifest,
                    member: *member,
                    registry: None,
                    ext_ws_root: None,
                    dep_pkgs: vec![None; count],
                    dep_platform_ok_target: vec![true; count],
                    dep_platform_ok_host: vec![true; count],
                }
            })
            .collect();
        let names: Vec<String> = packages.iter().map(|p| p.manifest.name.clone()).collect();
        for pkg in &mut packages {
            for (index, entry) in pkg.manifest.deps.iter().enumerate() {
                pkg.dep_pkgs[index] = names.iter().position(|name| *name == entry.package);
                let ok = entry.platform.is_none();
                pkg.dep_platform_ok_target[index] = ok;
                pkg.dep_platform_ok_host[index] = ok;
            }
        }
        packages
    }
}

/// A registry package `<name> 1.0.0` whose directory is below `root`.
pub(crate) fn registry_pkg(name: &str, root: &Path) -> RegistryPkg {
    let tree = xqua_fetch::LockedTree {
        name: name.to_string(),
        version: "1.0.0".to_string(),
        source: "registry+https://github.com/rust-lang/crates.io-index".to_string(),
        checksum: "0".repeat(64),
        tree: xqua_cas::TreeHash::parse("0".repeat(64)).expect("tree"),
    };
    let set = xqua_bridge::CrateSet::new(root.to_path_buf(), &[tree]).expect("names");
    RegistryPkg::new(set.iter().next().expect("one crate"))
}

/// Index of the package named `name`.
pub(crate) fn find(packages: &[Package], name: &str) -> usize {
    packages
        .iter()
        .position(|p| p.manifest.name == name)
        .unwrap_or_else(|| panic!("no package {name}"))
}

/// A default request (default features on) for each named member.
pub(crate) fn roots(packages: &[Package], names: &[&str]) -> Vec<(usize, Request)> {
    names
        .iter()
        .map(|name| {
            (
                find(packages, name),
                Request {
                    features: Vec::new(),
                    default: true,
                    all: false,
                },
            )
        })
        .collect()
}

/// Resolve features for `selected` and build the graph.
pub(crate) fn graph(
    packages: Vec<Package>,
    selected: &[&str],
    profiles: &Profiles,
    profile: ProfileName,
    mode: Mode,
) -> xqua_os::Result<(UnitGraph, FeatureMap)> {
    let argv = vec!["xqua".to_string(), mode.as_str().to_string()];
    let args = parse_engine_argv(&argv)?.expect("valid mode");
    graph_args(packages, selected, profiles, profile, &args)
}

/// Resolve features for `selected` and build the graph with explicit `EngineArgs`.
pub(crate) fn graph_args(
    packages: Vec<Package>,
    selected: &[&str],
    profiles: &Profiles,
    profile: ProfileName,
    args: &EngineArgs,
) -> xqua_os::Result<(UnitGraph, FeatureMap)> {
    let requests = roots(&packages, selected);
    let include_dev = args.mode == Mode::Test
        || args.tests
        || !args.test.is_empty()
        || args.examples
        || !args.example.is_empty()
        || args.all_targets;
    let map = features::resolve(&packages, &requests, include_dev)?;
    let selected: Vec<usize> = requests.iter().map(|(pkg, _)| *pkg).collect();
    let target = args.target.as_deref().unwrap_or(xqua_eco_rust::HOST_TRIPLE);
    let graph = graph::build(
        packages,
        &BuildInputs {
            features: &map,
            profiles,
            profile,
            mode: args.mode,
            args,
            toolchain_id: TOOLCHAIN,
            target,
            explicit_target: args.target.is_some(),
            selected: &selected,
        },
    )?;
    Ok((graph, map))
}

/// Resolve features and build a graph from raw CLI arguments (including `xqua rustc --crate-type ...`).
#[cfg(test)]
pub(crate) fn graph_argv(
    packages: Vec<Package>,
    selected: &[&str],
    profiles: &Profiles,
    profile: ProfileName,
    argv: &[&str],
) -> xqua_os::Result<(UnitGraph, FeatureMap, EngineArgs)> {
    let owned: Vec<String> = argv.iter().map(|s| (*s).to_string()).collect();
    let args = parse_engine_argv(&owned)?.expect("valid engine argv");
    let (graph, map) = graph_args(packages, selected, profiles, profile, &args)?;
    Ok((graph, map, args))
}
