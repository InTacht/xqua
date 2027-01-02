//! The unit graph. [`build`] is the only constructor and returns an error
//! rather than a partial graph.
//!
//! Unit identity is `(UnitKey, resolved direct deps)` (equivalently, `UnitKey`
//! plus transitive dependency closure); `for_host` is not part of it. Units
//! are first built per side (target or host), then a height-stratified sharing
//! pass resolves deferred debuginfo: a deferred host unit adopts an explicit
//! unit's debuginfo and merges into it only when both `UnitKey` and resolved
//! dependency closure match; otherwise it gets debuginfo 0.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use xqua_cas::hash::{hash, hex_trunc};
use xqua_eco_rust::{
    build_manifest::{BuildDepKind, BuildManifest, BuildScript, Profiles, TestTarget, check_name},
    cfg::Cfg,
};
use xqua_os::{Error, Result};

use crate::{
    AffectedCheckTarget, AffectedFilter, AffectedTarget, AffectedTargetKind, CheckTargetKind,
    EngineArgs, Mode,
    features::FeatureMap,
    keys,
    profile::{self, LtoSetting, Profile, ProfileName},
};

/// A registry package's read-only directory and verified tree.
#[derive(Clone, Debug)]
pub(crate) struct RegistryPkg {
    /// `<crates root>/<crate id>/<name>-<version>`.
    pub(crate) dir: std::path::PathBuf,
    /// The package's CAS tree hash (the bridge verifies the crate every run).
    pub(crate) tree: String,
    /// The identity of source, name, version, checksum, and content.
    pub(crate) crate_id: xqua_bridge::CrateId,
}

impl RegistryPkg {
    pub(crate) fn new(krate: &xqua_bridge::CrateDir) -> Self {
        RegistryPkg {
            dir: krate.pkg_dir.clone(),
            tree: krate.tree.as_str().to_string(),
            crate_id: krate.id.clone(),
        }
    }

    /// `<name>-<version>`.
    pub(crate) fn dir_name(&self) -> String {
        self.dir
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default()
    }
}

/// Target platform filtering for feature and dependency graph resolution.
#[derive(Clone, Debug)]
pub enum PlatformFilter<'a> {
    /// Unfiltered: every `[target.<expr>]` dependency matches (default `xqua metadata`).
    All,
    /// Multi-target union: target-side deps match if they match ANY `(triple, cfgs)`
    /// in `targets`; host-side deps (build-deps, proc-macros, and their transitive deps)
    /// match against `(host_triple, host_cfgs)`.
    Targets {
        host_triple: &'a str,
        host_cfgs: &'a [Cfg],
        targets: &'a [(String, Vec<Cfg>)],
    },
}

/// One package reachable from the selected members.
#[derive(Clone, Debug)]
pub(crate) struct Package {
    pub(crate) manifest: BuildManifest,
    pub(crate) member: bool,
    pub(crate) registry: Option<RegistryPkg>,
    pub(crate) ext_ws_root: Option<std::path::PathBuf>,
    /// Per manifest dependency entry: the locked package, when locked.
    pub(crate) dep_pkgs: Vec<Option<usize>>,
    /// Per manifest dependency entry: its platform matches the target triple.
    pub(crate) dep_platform_ok_target: Vec<bool>,
    /// Per manifest dependency entry: its platform matches the host triple.
    pub(crate) dep_platform_ok_host: Vec<bool>,
    /// `path:<workspace-relative dir>` or the registry source URL.
    pub(crate) source_text: String,
}

impl Package {
    pub(crate) fn is_proc_macro(&self) -> bool {
        self.manifest.lib.as_ref().is_some_and(|lib| lib.proc_macro)
    }

    pub(crate) fn has_script(&self) -> bool {
        matches!(self.manifest.build, BuildScript::Path(_))
    }

    pub(crate) fn dep_platform_ok(&self, dep: usize, host: bool) -> bool {
        if host {
            self.dep_platform_ok_host[dep]
        } else {
            self.dep_platform_ok_target[dep]
        }
    }

    pub(crate) fn dep_platform_ok_with(
        &self,
        dep: usize,
        host: bool,
        filter: &PlatformFilter<'_>,
    ) -> bool {
        match filter {
            PlatformFilter::All => true,
            PlatformFilter::Targets {
                host_triple,
                host_cfgs,
                targets,
            } => match &self.manifest.deps[dep].platform {
                None => true,
                Some(platform) => {
                    if host {
                        platform.matches(host_triple, host_cfgs)
                    } else {
                        targets
                            .iter()
                            .any(|(triple, cfgs)| platform.matches(triple, cfgs))
                    }
                }
            },
        }
    }

    /// True when `[lib]` can be linked by downstream Rust crates (`lib`,
    /// `rlib`, or `proc-macro`).
    pub(crate) fn has_rust_linkable_lib(&self) -> bool {
        self.manifest.lib.as_ref().is_some_and(|lib| {
            lib.proc_macro
                || lib
                    .crate_types
                    .iter()
                    .any(|ty| matches!(ty.as_str(), "lib" | "rlib"))
        })
    }
}

/// Whether a unit compiles for the host triple or an explicit `--target`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum CompileKind {
    Host,
    Target,
}

impl CompileKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            CompileKind::Host => "host",
            CompileKind::Target => "target",
        }
    }
}

/// Which target of a package a unit compiles or runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Target {
    Lib,
    Bin(usize),
    Example(usize),
    BuildScript,
    Run,
    LibTest,
    BinTest(usize),
    Test(usize),
    ExampleTest(usize),
    Bench(usize),
}

/// The rustc mode of a unit; `Run` for a build-script run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum UnitMode {
    Check,
    Build,
    Clippy,
    Run,
}

impl UnitMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            UnitMode::Check => "check",
            UnitMode::Build => "build",
            UnitMode::Clippy => "clippy",
            UnitMode::Run => "run",
        }
    }
}

/// Unit identity.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct UnitKey {
    pub(crate) pkg: usize,
    pub(crate) target: Target,
    pub(crate) kind: CompileKind,
    pub(crate) mode: UnitMode,
    pub(crate) profile: Profile,
    pub(crate) features: Vec<String>,
    pub(crate) crate_type_override: Option<Vec<String>>,
    pub(crate) extra_rustc_args: Vec<String>,
}

/// cargo's per-unit LTO decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Lto {
    Run(Option<&'static str>),
    Off,
    OnlyBitcode,
    OnlyObject,
    ObjectAndBitcode,
}

/// One dependency edge of a unit.
#[derive(Clone, Debug)]
pub(crate) struct UnitDep {
    pub(crate) unit: usize,
    /// The `--extern` name for a lib dependency.
    pub(crate) extern_name: Option<String>,
}

/// One unit of the final graph.
#[derive(Clone, Debug)]
pub(crate) struct Unit {
    pub(crate) key: UnitKey,
    /// True when every path that reaches this unit is a host path.
    pub(crate) host_only: bool,
    pub(crate) deps: Vec<UnitDep>,
    pub(crate) emit: &'static str,
    pub(crate) lto: Lto,
    pub(crate) metadata: String,
    pub(crate) extra: String,
    /// The package is one of the selected members (`CARGO_PRIMARY_PACKAGE`).
    pub(crate) primary: bool,
    /// A selected root unit (uplifted in build mode when it is a bin).
    pub(crate) root: bool,
}

/// Per-package doctest descriptor for `Mode::Test`.
#[derive(Clone, Debug)]
pub struct DoctestPlan {
    pub(crate) pkg: usize,
    pub(crate) lib_unit: usize,
    pub(crate) deps: Vec<UnitDep>,
    pub(crate) to_link: Vec<usize>,
    pub(crate) plugins: Vec<usize>,
    pub(crate) features: Vec<String>,
    pub(crate) edition: String,
    pub(crate) crate_name: String,
    pub(crate) crate_types: Vec<String>,
}

/// The graph one engine run executes.
#[derive(Debug)]
pub struct UnitGraph {
    pub(crate) packages: Vec<Package>,
    pub(crate) units: Vec<Unit>,
    /// Dependencies before dependents.
    pub(crate) order: Vec<usize>,
    pub(crate) doctests: Vec<DoctestPlan>,
    pub(crate) test_bin_deps: BTreeSet<usize>,
    pub(crate) selected: Vec<usize>,
    pub(crate) pruned_suite_ids: Vec<String>,
}

impl UnitGraph {
    /// The empty graph a plan carries until `plan::resolve` replaces it.
    pub(crate) fn pending() -> Self {
        UnitGraph {
            packages: Vec::new(),
            units: Vec::new(),
            order: Vec::new(),
            doctests: Vec::new(),
            test_bin_deps: BTreeSet::new(),
            selected: Vec::new(),
            pruned_suite_ids: Vec::new(),
        }
    }

    /// Number of units.
    pub fn len(&self) -> usize {
        self.units.len()
    }

    /// True for a graph without units.
    pub fn is_empty(&self) -> bool {
        self.units.is_empty()
    }

    /// Runnable test targets (`LibTest`, `BinTest`, `Test`, `Doctest`) present in this graph.
    pub fn selected_test_targets(&self) -> Vec<AffectedTarget> {
        let mut out = BTreeSet::new();
        for unit in &self.units {
            if !unit.root {
                continue;
            }
            let pkg = &self.packages[unit.key.pkg].manifest;
            match unit.key.target {
                Target::LibTest => {
                    if let Some(lib) = &pkg.lib {
                        out.insert(AffectedTarget {
                            package: pkg.name.clone(),
                            kind: AffectedTargetKind::Lib,
                            name: lib.name.clone(),
                        });
                    }
                }
                Target::BinTest(index) => {
                    if let Some(bin) = pkg.bins.get(index) {
                        out.insert(AffectedTarget {
                            package: pkg.name.clone(),
                            kind: AffectedTargetKind::Bin,
                            name: bin.name.clone(),
                        });
                    }
                }
                Target::Test(index) => {
                    if let Some(test) = pkg.tests.get(index) {
                        out.insert(AffectedTarget {
                            package: pkg.name.clone(),
                            kind: AffectedTargetKind::Test,
                            name: test.name.clone(),
                        });
                    }
                }
                _ => {}
            }
        }
        for dt in &self.doctests {
            let pkg = &self.packages[dt.pkg].manifest;
            out.insert(AffectedTarget {
                package: pkg.name.clone(),
                kind: AffectedTargetKind::Doctest,
                name: dt.crate_name.clone(),
            });
        }
        out.into_iter().collect()
    }

    /// Checkable targets (`Lib`, `LibTest`, `Bin`, `BinTest`, `Test`) selected in this graph.
    pub fn selected_check_targets(&self) -> Vec<AffectedCheckTarget> {
        let mut out = BTreeSet::new();
        for unit in &self.units {
            if !unit.root {
                continue;
            }
            let pkg = &self.packages[unit.key.pkg].manifest;
            match unit.key.target {
                Target::Lib => {
                    if let Some(lib) = &pkg.lib {
                        out.insert(AffectedCheckTarget {
                            package: pkg.name.clone(),
                            kind: CheckTargetKind::Lib,
                            name: lib.name.clone(),
                        });
                    }
                }
                Target::LibTest => {
                    if let Some(lib) = &pkg.lib {
                        out.insert(AffectedCheckTarget {
                            package: pkg.name.clone(),
                            kind: CheckTargetKind::LibTest,
                            name: lib.name.clone(),
                        });
                    }
                }
                Target::Bin(index) => {
                    if let Some(bin) = pkg.bins.get(index) {
                        out.insert(AffectedCheckTarget {
                            package: pkg.name.clone(),
                            kind: CheckTargetKind::Bin,
                            name: bin.name.clone(),
                        });
                    }
                }
                Target::BinTest(index) => {
                    if let Some(bin) = pkg.bins.get(index) {
                        out.insert(AffectedCheckTarget {
                            package: pkg.name.clone(),
                            kind: CheckTargetKind::BinTest,
                            name: bin.name.clone(),
                        });
                    }
                }
                Target::Test(index) => {
                    if let Some(test) = pkg.tests.get(index) {
                        out.insert(AffectedCheckTarget {
                            package: pkg.name.clone(),
                            kind: CheckTargetKind::Test,
                            name: test.name.clone(),
                        });
                    }
                }
                Target::BuildScript
                | Target::Run
                | Target::Example(_)
                | Target::ExampleTest(_)
                | Target::Bench(_) => {}
            }
        }
        out.into_iter().collect()
    }

    pub(crate) fn pkg(&self, unit: usize) -> &Package {
        &self.packages[self.units[unit].key.pkg]
    }

    /// A short label: `name version target`.
    pub(crate) fn label(&self, unit: usize) -> String {
        let key = &self.units[unit].key;
        let pkg = &self.packages[key.pkg].manifest;
        let target = match key.target {
            Target::Lib => "lib".to_string(),
            Target::Bin(index) => format!("bin {}", pkg.bins[index].name),
            Target::Example(index) => format!("example {}", pkg.examples[index].name),
            Target::BuildScript => "build-script".to_string(),
            Target::Run => "build-script run".to_string(),
            Target::LibTest => "lib test".to_string(),
            Target::BinTest(index) => format!("bin {} test", pkg.bins[index].name),
            Target::Test(index) => format!("test {}", pkg.tests[index].name),
            Target::ExampleTest(index) => format!("example {} test", pkg.examples[index].name),
            Target::Bench(index) => format!("bench {}", pkg.benches[index].name),
        };
        format!("{} {} ({target})", pkg.name, pkg.version)
    }

    /// The crate name rustc is given.
    pub(crate) fn crate_name(&self, unit: usize) -> String {
        let key = &self.units[unit].key;
        let pkg = &self.packages[key.pkg].manifest;
        match key.target {
            Target::Lib | Target::LibTest => pkg
                .lib
                .as_ref()
                .map(|lib| lib.name.clone())
                .unwrap_or_default(),
            Target::Bin(index) | Target::BinTest(index) => pkg.bins[index].name.replace('-', "_"),
            Target::Example(index) | Target::ExampleTest(index) => {
                pkg.examples[index].name.replace('-', "_")
            }
            Target::Test(index) => pkg.tests[index].name.replace('-', "_"),
            Target::Bench(index) => pkg.benches[index].name.replace('-', "_"),
            Target::BuildScript | Target::Run => "build_script_build".to_string(),
        }
    }

    /// True for an integration test, not for an example that runs as a test.
    pub(crate) fn is_integration_test(&self, unit: usize) -> bool {
        matches!(self.units[unit].key.target, Target::Test(_))
    }

    /// True for a proc-macro lib or a build-script compile or run.
    pub(crate) fn target_for_host(&self, unit: usize) -> bool {
        match self.units[unit].key.target {
            Target::Lib => self.pkg(unit).is_proc_macro(),
            Target::Bin(_)
            | Target::Example(_)
            | Target::LibTest
            | Target::BinTest(_)
            | Target::Test(_)
            | Target::ExampleTest(_)
            | Target::Bench(_) => false,
            Target::BuildScript | Target::Run => true,
        }
    }

    /// Effective crate types for a unit, accounting for `crate_type_override`
    /// on a `Mode::Rustc` root and Rust-linkable selection on non-root libs.
    pub(crate) fn effective_crate_types(&self, unit: usize) -> Vec<String> {
        let u = &self.units[unit];
        let pkg = self.pkg(unit);
        match u.key.target {
            Target::Lib if pkg.is_proc_macro() => vec!["proc-macro".to_string()],
            Target::Lib if u.root => {
                if let Some(override_types) = &u.key.crate_type_override {
                    override_types.clone()
                } else {
                    pkg.manifest
                        .lib
                        .as_ref()
                        .map(|lib| lib.crate_types.clone())
                        .unwrap_or_else(|| vec!["lib".to_string()])
                }
            }
            Target::Lib => {
                let ty = pkg
                    .manifest
                    .lib
                    .as_ref()
                    .and_then(|lib| crate::rustc_args::rust_linkable_crate_type(&lib.crate_types))
                    .unwrap_or("lib");
                vec![ty.to_string()]
            }
            Target::Bin(_)
            | Target::Example(_)
            | Target::BuildScript
            | Target::LibTest
            | Target::BinTest(_)
            | Target::Test(_)
            | Target::ExampleTest(_)
            | Target::Bench(_) => {
                vec!["bin".to_string()]
            }
            Target::Run => Vec::new(),
        }
    }

    /// True when this `Target::Lib` unit emits an rlib (non-proc-macro lib
    /// with `lib` or `rlib` crate-type; non-root libs are always Rust-linkable).
    pub(crate) fn has_rlib(&self, unit: usize) -> bool {
        let u = &self.units[unit];
        if u.key.target != Target::Lib || self.pkg(unit).is_proc_macro() {
            return false;
        }
        self.effective_crate_types(unit)
            .iter()
            .any(|ty| matches!(ty.as_str(), "lib" | "rlib"))
    }

    /// True when this root `Target::Lib` unit emits a `cdylib`.
    pub(crate) fn has_cdylib(&self, unit: usize) -> bool {
        let u = &self.units[unit];
        u.root
            && u.key.target == Target::Lib
            && !self.pkg(unit).is_proc_macro()
            && self
                .effective_crate_types(unit)
                .iter()
                .any(|ty| ty == "cdylib")
    }

    /// True when this root `Target::Lib` unit emits a `staticlib`.
    pub(crate) fn has_staticlib(&self, unit: usize) -> bool {
        let u = &self.units[unit];
        u.root
            && u.key.target == Target::Lib
            && !self.pkg(unit).is_proc_macro()
            && self
                .effective_crate_types(unit)
                .iter()
                .any(|ty| ty == "staticlib")
    }

    /// True when this `Target::Lib` unit emits only `lib`/`rlib` (no `cdylib`,
    /// `staticlib`, or `proc-macro`).
    pub(crate) fn is_pure_rlib(&self, unit: usize) -> bool {
        self.has_rlib(unit) && !self.has_cdylib(unit) && !self.has_staticlib(unit)
    }

    /// The runs of other packages that give `DEP_*` values to a run.
    pub(crate) fn links_providers(&self, run: usize) -> Vec<usize> {
        let pkg = self.units[run].key.pkg;
        self.units[run]
            .deps
            .iter()
            .map(|dep| dep.unit)
            .filter(|&dep| {
                self.units[dep].key.pkg != pkg && self.units[dep].key.target == Target::Run
            })
            .collect()
    }

    /// The `CompileScript` unit a `RunScript` executes.
    pub(crate) fn script_compile(&self, run: usize) -> usize {
        self.units[run]
            .deps
            .iter()
            .map(|dep| dep.unit)
            .find(|dep| self.units[*dep].key.target == Target::BuildScript)
            .unwrap_or(run)
    }

    /// The `RunScript` unit among a unit's direct dependencies, for the
    /// unit's own package.
    pub(crate) fn own_run(&self, unit: usize) -> Option<usize> {
        let pkg = self.units[unit].key.pkg;
        self.units[unit]
            .deps
            .iter()
            .map(|dep| dep.unit)
            .find(|dep| {
                self.units[*dep].key.target == Target::Run && self.units[*dep].key.pkg == pkg
            })
    }
}

/// Everything [`build`] needs besides the packages.
pub(crate) struct BuildInputs<'a> {
    pub(crate) features: &'a FeatureMap,
    pub(crate) profiles: &'a Profiles,
    pub(crate) profile: ProfileName,
    pub(crate) mode: Mode,
    pub(crate) args: &'a EngineArgs,
    pub(crate) toolchain_id: &'a str,
    pub(crate) target: &'a str,
    pub(crate) explicit_target: bool,
    /// The selected members.
    pub(crate) selected: &'a [usize],
}

struct PreUnit {
    key: UnitKey,
    for_host: bool,
    deps: Vec<UnitDep>,
}

struct PreDoctest {
    pkg: usize,
    lib_unit: usize,
    deps: Vec<UnitDep>,
    features: Vec<String>,
    edition: String,
    crate_name: String,
    crate_types: Vec<String>,
}

struct Builder<'a> {
    pkgs: &'a [Package],
    inputs: &'a BuildInputs<'a>,
    pre: Vec<PreUnit>,
    index: HashMap<(UnitKey, bool), usize>,
    test_bin_deps: BTreeSet<usize>,
    clippy_scripts: Vec<usize>,
    /// Units added now belong to a test target. cargo ignores the profile's
    /// `panic` for test targets and their dependencies, except for the bins of
    /// an integration test. With `panic = "abort"`, a dependency of both a test
    /// and a normal target is two units.
    unwind: bool,
}

pub(crate) fn dep_extern_name(pkgs: &[Package], pkg: usize, dep: usize, target: usize) -> String {
    let entry = &pkgs[pkg].manifest.deps[dep];
    if entry.name != entry.package {
        entry.name.replace('-', "_")
    } else {
        pkgs[target]
            .manifest
            .lib
            .as_ref()
            .map(|lib| lib.name.clone())
            .unwrap_or_else(|| entry.name.replace('-', "_"))
    }
}

/// Build the unit graph.
pub(crate) fn build(packages: Vec<Package>, inputs: &BuildInputs<'_>) -> Result<UnitGraph> {
    let active_map: BTreeMap<usize, BTreeSet<String>> = inputs
        .selected
        .iter()
        .map(|&pkg| {
            (
                pkg,
                inputs.features.features(pkg, false).into_iter().collect(),
            )
        })
        .collect();
    for name in &inputs.args.bin {
        let found =
            inputs.selected.iter().any(|&pkg| {
                let active = &active_map[&pkg];
                packages[pkg].manifest.bins.iter().any(|b| {
                    b.name == *name && b.required_features.iter().all(|f| active.contains(f))
                })
            });
        if !found {
            return Err(Error::operational(
                "build.target_not_found",
                format!("no bin target named `{name}` in selected packages"),
            ));
        }
    }
    for name in &inputs.args.test {
        let found =
            inputs.selected.iter().any(|&pkg| {
                let active = &active_map[&pkg];
                packages[pkg].manifest.tests.iter().any(|t| {
                    t.name == *name && t.required_features.iter().all(|f| active.contains(f))
                })
            });
        if !found {
            return Err(Error::operational(
                "build.target_not_found",
                format!("no test target named `{name}` in selected packages"),
            ));
        }
    }
    for name in &inputs.args.example {
        let found = inputs.selected.iter().any(|&pkg| {
            let active = &active_map[&pkg];
            packages[pkg].manifest.examples.iter().any(|ex| {
                ex.name == *name && ex.required_features.iter().all(|f| active.contains(f))
            })
        });
        if !found {
            return Err(Error::operational(
                "build.target_not_found",
                format!("no example target named `{name}` in selected packages"),
            ));
        }
    }
    for name in &inputs.args.bench {
        let found =
            inputs.selected.iter().any(|&pkg| {
                let active = &active_map[&pkg];
                packages[pkg].manifest.benches.iter().any(|b| {
                    b.name == *name && b.required_features.iter().all(|f| active.contains(f))
                })
            });
        if !found {
            return Err(Error::operational(
                "build.target_not_found",
                format!("no bench target named `{name}` in selected packages"),
            ));
        }
    }
    match (inputs.mode, &inputs.args.affected_filter) {
        (Mode::Build | Mode::Bench | Mode::Rustc, Some(_)) => {
            return Err(Error::invariant(
                "engine.affected_build_forbidden",
                "affected_filter is forbidden in Mode::Build, Mode::Bench, and Mode::Rustc",
            ));
        }
        (Mode::Test, Some(AffectedFilter::Check(_)))
        | (Mode::Check | Mode::Clippy, Some(AffectedFilter::Test(_))) => {
            return Err(Error::invariant(
                "engine.affected_filter_mismatch",
                "affected_filter variant does not match engine mode",
            ));
        }
        _ => {}
    }

    let mut builder = Builder {
        pkgs: &packages,
        inputs,
        pre: Vec::new(),
        index: HashMap::new(),
        test_bin_deps: BTreeSet::new(),
        clippy_scripts: Vec::new(),
        // The lib that `--tests` adds serves only tests.
        unwind: inputs.mode == Mode::Test
            || (inputs.args.tests && !inputs.args.lib && !inputs.args.all_targets),
    };
    let mode = match inputs.mode {
        Mode::Check => UnitMode::Check,
        Mode::Clippy => UnitMode::Clippy,
        Mode::Build | Mode::Test | Mode::Bench | Mode::Rustc => UnitMode::Build,
    };
    let args = inputs.args;
    let any_selector = args.lib
        || args.bins
        || !args.bin.is_empty()
        || args.examples
        || !args.example.is_empty()
        || args.tests
        || !args.test.is_empty()
        || args.benches
        || !args.bench.is_empty()
        || args.doc
        || args.all_targets;
    let mut pre_roots = Vec::new();
    let mut pre_doctests = Vec::new();
    let mut pruned_suite_ids = Vec::new();
    let filter_prune_targets = args.mode == Mode::Test
        && !args.no_run
        && !args.no_test_prune
        && !args.pruned_targets.is_empty();
    let names_test = |test: &TestTarget| args.test.contains(&test.name);
    let is_pruned = |pkg_name: &str, kind: AffectedTargetKind, name: &str| -> bool {
        filter_prune_targets
            && args.pruned_targets.contains(&AffectedTarget {
                package: pkg_name.to_string(),
                kind,
                name: name.to_string(),
            })
    };
    let test_pruned = |pkg: &BuildManifest, test: &TestTarget| {
        is_pruned(&pkg.name, AffectedTargetKind::Test, &test.name)
    };
    if inputs.mode == Mode::Rustc {
        let mut candidates = Vec::new();
        for &pkg in inputs.selected {
            let manifest = &packages[pkg].manifest;
            let active = &active_map[&pkg];
            let active_bins: Vec<usize> = manifest
                .bins
                .iter()
                .enumerate()
                .filter(|(_, bin)| bin.required_features.iter().all(|f| active.contains(f)))
                .map(|(i, _)| i)
                .collect();
            let active_tests: Vec<usize> = manifest
                .tests
                .iter()
                .enumerate()
                .filter(|(_, test)| test.required_features.iter().all(|f| active.contains(f)))
                .map(|(i, _)| i)
                .collect();
            let active_examples: Vec<usize> = manifest
                .examples
                .iter()
                .enumerate()
                .filter(|(_, ex)| ex.required_features.iter().all(|f| active.contains(f)))
                .map(|(i, _)| i)
                .collect();
            let host = packages[pkg].is_proc_macro();
            if !any_selector {
                if manifest.lib.is_some() {
                    candidates.push(RustcCandidate::Lib { pkg, host });
                }
                for index in active_bins {
                    candidates.push(RustcCandidate::Bin { pkg, index });
                }
            } else {
                if (args.lib || args.tests || args.all_targets) && manifest.lib.is_some() {
                    candidates.push(RustcCandidate::Lib { pkg, host });
                }
                if (args.tests || args.all_targets) && manifest.lib.as_ref().is_some_and(|l| l.test)
                {
                    candidates.push(RustcCandidate::LibTest { pkg });
                }
                for &index in &active_bins {
                    if args.bins
                        || args.all_targets
                        || args.bin.contains(&manifest.bins[index].name)
                    {
                        candidates.push(RustcCandidate::Bin { pkg, index });
                    }
                    if (args.tests || args.all_targets) && manifest.bins[index].test {
                        candidates.push(RustcCandidate::BinTest { pkg, index });
                    }
                }
                for index in active_tests {
                    if (args.tests || args.all_targets) && manifest.tests[index].test
                        || names_test(&manifest.tests[index])
                    {
                        candidates.push(RustcCandidate::Test { pkg, index });
                    }
                }
                for index in active_examples {
                    if args.examples
                        || args.all_targets
                        || args.example.contains(&manifest.examples[index].name)
                    {
                        candidates.push(RustcCandidate::Example { pkg, index });
                    }
                }
            }
        }
        match candidates.as_slice() {
            [] => {
                return Err(Error::operational(
                    "build.target_not_found",
                    "no target selected for xqua rustc",
                ));
            }
            [only] => {
                let crate_type_override = if !args.crate_types.is_empty() {
                    let RustcCandidate::Lib { pkg, host } = only else {
                        return Err(Error::operational(
                            "conformance.rustc_crate_type_target",
                            "--crate-type can only be used with a library target",
                        ));
                    };
                    if *host
                        || !args.crate_types.iter().all(|ty| {
                            matches!(ty.as_str(), "lib" | "rlib" | "cdylib" | "staticlib")
                        })
                    {
                        return Err(Error::operational(
                            "conformance.target_kind",
                            format!(
                                "`{}` builds crate-type {:?}; use --via cargo",
                                packages[*pkg].manifest.name, args.crate_types
                            ),
                        ));
                    }
                    Some(args.crate_types.clone())
                } else {
                    None
                };
                let extra_args = args.rustc_args.clone();
                let root = match *only {
                    RustcCandidate::Lib { pkg, host } => builder.lib_unit_with(
                        pkg,
                        host,
                        mode,
                        false,
                        crate_type_override,
                        extra_args,
                    )?,
                    RustcCandidate::LibTest { pkg } => {
                        builder.lib_test_unit_with(pkg, mode, extra_args)?
                    }
                    RustcCandidate::Bin { pkg, index } => {
                        builder.bin_unit_with(pkg, index, mode, extra_args)?
                    }
                    RustcCandidate::BinTest { pkg, index } => {
                        builder.bin_test_unit_with(pkg, index, mode, extra_args)?
                    }
                    RustcCandidate::Test { pkg, index } => {
                        let manifest = &packages[pkg].manifest;
                        let active = &active_map[&pkg];
                        let active_bins: Vec<usize> = manifest
                            .bins
                            .iter()
                            .enumerate()
                            .filter(|(_, bin)| {
                                bin.required_features.iter().all(|f| active.contains(f))
                            })
                            .map(|(i, _)| i)
                            .collect();
                        builder.test_unit_with(pkg, index, mode, &active_bins, extra_args)?
                    }
                    RustcCandidate::Example { pkg, index } => {
                        builder.example_unit_with(pkg, index, mode, extra_args)?
                    }
                };
                pre_roots.push(root);
            }
            many => {
                let labels: Vec<String> = many.iter().map(|c| c.label(&packages)).collect();
                return Err(Error::operational(
                    "conformance.rustc_multiple_targets",
                    format!(
                        "xqua rustc requires a single target, found {}: {}",
                        many.len(),
                        labels.join(", ")
                    ),
                ));
            }
        }
    } else {
        for &pkg in inputs.selected {
            let manifest = &packages[pkg].manifest;
            let active = &active_map[&pkg];
            let active_bins: Vec<usize> = manifest
                .bins
                .iter()
                .enumerate()
                .filter(|(_, bin)| bin.required_features.iter().all(|f| active.contains(f)))
                .map(|(i, _)| i)
                .collect();
            let active_tests: Vec<usize> = manifest
                .tests
                .iter()
                .enumerate()
                .filter(|(_, test)| test.required_features.iter().all(|f| active.contains(f)))
                .map(|(i, _)| i)
                .collect();
            let active_examples: Vec<usize> = manifest
                .examples
                .iter()
                .enumerate()
                .filter(|(_, ex)| ex.required_features.iter().all(|f| active.contains(f)))
                .map(|(i, _)| i)
                .collect();
            let host = packages[pkg].is_proc_macro();

            if inputs.mode == Mode::Bench {
                let active_benches: Vec<usize> = manifest
                    .benches
                    .iter()
                    .enumerate()
                    .filter(|(_, b)| b.required_features.iter().all(|f| active.contains(f)))
                    .map(|(i, _)| i)
                    .collect();
                for &index in &active_benches {
                    let b = &manifest.benches[index];
                    let selected = if args.bench.is_empty() {
                        b.bench
                    } else {
                        args.bench.contains(&b.name)
                    };
                    if selected {
                        pre_roots.push(builder.bench_unit(pkg, index, mode)?);
                    }
                }
            } else if inputs.mode == Mode::Test {
                if let Some(filter @ AffectedFilter::Test(_)) = &args.affected_filter {
                    // R8: gate test-target insertion BEFORE interning into builder.pre so
                    // unaffected targets and their exclusive dependencies are never compiled.
                    if !any_selector {
                        if let Some(lib) = &manifest.lib {
                            if lib.test
                                && filter.contains_test(
                                    &manifest.name,
                                    AffectedTargetKind::Lib,
                                    &lib.name,
                                )
                            {
                                if is_pruned(&manifest.name, AffectedTargetKind::Lib, &lib.name) {
                                    pruned_suite_ids.push(format!("{}::lib", manifest.name));
                                } else {
                                    pre_roots.push(builder.lib_test_unit(pkg, mode)?);
                                }
                            }
                            if lib.doctest
                                && packages[pkg].has_rust_linkable_lib()
                                && filter.contains_test(
                                    &manifest.name,
                                    AffectedTargetKind::Doctest,
                                    &lib.name,
                                )
                            {
                                pre_roots.push(builder.lib_unit_in(pkg, host, mode, false)?);
                                pre_doctests.push(builder.doctest_plan(pkg)?);
                            }
                        }
                        for &index in &active_bins {
                            if manifest.bins[index].test
                                && filter.contains_test(
                                    &manifest.name,
                                    AffectedTargetKind::Bin,
                                    &manifest.bins[index].name,
                                )
                            {
                                if is_pruned(
                                    &manifest.name,
                                    AffectedTargetKind::Bin,
                                    &manifest.bins[index].name,
                                ) {
                                    pruned_suite_ids.push(format!(
                                        "{}::bin:{}",
                                        manifest.name, manifest.bins[index].name
                                    ));
                                } else {
                                    pre_roots.push(builder.bin_test_unit(pkg, index, mode)?);
                                }
                            }
                        }
                        for &index in &active_tests {
                            if manifest.tests[index].test
                                && filter.contains_test(
                                    &manifest.name,
                                    AffectedTargetKind::Test,
                                    &manifest.tests[index].name,
                                )
                            {
                                if test_pruned(manifest, &manifest.tests[index]) {
                                    pruned_suite_ids.push(format!(
                                        "{}::test:{}",
                                        manifest.name, manifest.tests[index].name
                                    ));
                                } else {
                                    pre_roots.push(builder.test_unit(
                                        pkg,
                                        index,
                                        mode,
                                        &active_bins,
                                    )?);
                                }
                            }
                        }
                        for &index in &active_examples {
                            if manifest.examples[index].test {
                                pre_roots.push(builder.example_test_unit(pkg, index, mode)?);
                            }
                        }
                    } else if args.doc {
                        if let Some(lib) = &manifest.lib
                            && lib.doctest
                            && packages[pkg].has_rust_linkable_lib()
                            && filter.contains_test(
                                &manifest.name,
                                AffectedTargetKind::Doctest,
                                &lib.name,
                            )
                        {
                            pre_roots.push(builder.lib_unit_in(pkg, host, mode, false)?);
                            pre_doctests.push(builder.doctest_plan(pkg)?);
                        }
                    } else {
                        if let Some(lib) = &manifest.lib
                            && (args.lib || args.all_targets || (args.tests && lib.test))
                            && filter.contains_test(
                                &manifest.name,
                                AffectedTargetKind::Lib,
                                &lib.name,
                            )
                        {
                            if is_pruned(&manifest.name, AffectedTargetKind::Lib, &lib.name) {
                                pruned_suite_ids.push(format!("{}::lib", manifest.name));
                            } else {
                                pre_roots.push(builder.lib_test_unit(pkg, mode)?);
                            }
                        }
                        for &index in &active_bins {
                            let bin_selected = args.bins
                                || args.all_targets
                                || args.bin.contains(&manifest.bins[index].name);
                            if (bin_selected || (args.tests && manifest.bins[index].test))
                                && filter.contains_test(
                                    &manifest.name,
                                    AffectedTargetKind::Bin,
                                    &manifest.bins[index].name,
                                )
                            {
                                if is_pruned(
                                    &manifest.name,
                                    AffectedTargetKind::Bin,
                                    &manifest.bins[index].name,
                                ) {
                                    pruned_suite_ids.push(format!(
                                        "{}::bin:{}",
                                        manifest.name, manifest.bins[index].name
                                    ));
                                } else {
                                    pre_roots.push(builder.bin_test_unit(pkg, index, mode)?);
                                }
                            }
                        }
                        for &index in &active_tests {
                            if ((args.tests || args.all_targets) && manifest.tests[index].test
                                || names_test(&manifest.tests[index]))
                                && filter.contains_test(
                                    &manifest.name,
                                    AffectedTargetKind::Test,
                                    &manifest.tests[index].name,
                                )
                            {
                                if test_pruned(manifest, &manifest.tests[index]) {
                                    pruned_suite_ids.push(format!(
                                        "{}::test:{}",
                                        manifest.name, manifest.tests[index].name
                                    ));
                                } else {
                                    pre_roots.push(builder.test_unit(
                                        pkg,
                                        index,
                                        mode,
                                        &active_bins,
                                    )?);
                                }
                            }
                        }
                        for &index in &active_examples {
                            let ex = &manifest.examples[index];
                            let ex_named = args.examples || args.example.contains(&ex.name);
                            if ex_named || ((args.tests || args.all_targets) && ex.test) {
                                pre_roots.push(builder.example_test_unit(pkg, index, mode)?);
                            } else if args.all_targets {
                                pre_roots.push(builder.example_unit(pkg, index, mode)?);
                            }
                        }
                    }
                } else if !any_selector {
                    if let Some(lib) = &manifest.lib {
                        pre_roots.push(builder.lib_unit_in(pkg, host, mode, false)?);
                        if lib.test {
                            if is_pruned(&manifest.name, AffectedTargetKind::Lib, &lib.name) {
                                pruned_suite_ids.push(format!("{}::lib", manifest.name));
                            } else {
                                pre_roots.push(builder.lib_test_unit(pkg, mode)?);
                            }
                        }
                        if lib.doctest && packages[pkg].has_rust_linkable_lib() {
                            pre_doctests.push(builder.doctest_plan(pkg)?);
                        }
                    }
                    for &index in &active_bins {
                        pre_roots.push(builder.bin_unit(pkg, index, mode)?);
                        if manifest.bins[index].test {
                            if is_pruned(
                                &manifest.name,
                                AffectedTargetKind::Bin,
                                &manifest.bins[index].name,
                            ) {
                                pruned_suite_ids.push(format!(
                                    "{}::bin:{}",
                                    manifest.name, manifest.bins[index].name
                                ));
                            } else {
                                pre_roots.push(builder.bin_test_unit(pkg, index, mode)?);
                            }
                        }
                    }
                    for &index in &active_tests {
                        if !manifest.tests[index].test {
                            continue;
                        }
                        if test_pruned(manifest, &manifest.tests[index]) {
                            pruned_suite_ids.push(format!(
                                "{}::test:{}",
                                manifest.name, manifest.tests[index].name
                            ));
                        } else {
                            pre_roots.push(builder.test_unit(pkg, index, mode, &active_bins)?);
                        }
                    }
                    for &index in &active_examples {
                        if manifest.examples[index].test {
                            pre_roots.push(builder.example_test_unit(pkg, index, mode)?);
                        }
                    }
                } else if args.doc {
                    if let Some(lib) = &manifest.lib
                        && lib.doctest
                        && packages[pkg].has_rust_linkable_lib()
                    {
                        pre_roots.push(builder.lib_unit_in(pkg, host, mode, false)?);
                        pre_doctests.push(builder.doctest_plan(pkg)?);
                    }
                } else {
                    if (args.tests || args.all_targets) && manifest.lib.is_some() {
                        pre_roots.push(builder.lib_unit_in(pkg, host, mode, false)?);
                    }
                    if let Some(lib) = &manifest.lib
                        && (args.lib || args.all_targets || (args.tests && lib.test))
                    {
                        if is_pruned(&manifest.name, AffectedTargetKind::Lib, &lib.name) {
                            pruned_suite_ids.push(format!("{}::lib", manifest.name));
                        } else {
                            pre_roots.push(builder.lib_test_unit(pkg, mode)?);
                        }
                    }
                    for &index in &active_bins {
                        let bin_selected = args.bins
                            || args.all_targets
                            || args.bin.contains(&manifest.bins[index].name);
                        if bin_selected {
                            pre_roots.push(builder.bin_unit(pkg, index, mode)?);
                        }
                        if bin_selected || (args.tests && manifest.bins[index].test) {
                            if is_pruned(
                                &manifest.name,
                                AffectedTargetKind::Bin,
                                &manifest.bins[index].name,
                            ) {
                                pruned_suite_ids.push(format!(
                                    "{}::bin:{}",
                                    manifest.name, manifest.bins[index].name
                                ));
                            } else {
                                pre_roots.push(builder.bin_test_unit(pkg, index, mode)?);
                            }
                        }
                    }
                    for &index in &active_tests {
                        if (args.tests || args.all_targets) && manifest.tests[index].test
                            || names_test(&manifest.tests[index])
                        {
                            if test_pruned(manifest, &manifest.tests[index]) {
                                pruned_suite_ids.push(format!(
                                    "{}::test:{}",
                                    manifest.name, manifest.tests[index].name
                                ));
                            } else {
                                pre_roots.push(builder.test_unit(
                                    pkg,
                                    index,
                                    mode,
                                    &active_bins,
                                )?);
                            }
                        }
                    }
                    for &index in &active_examples {
                        let ex = &manifest.examples[index];
                        let ex_named = args.examples || args.example.contains(&ex.name);
                        if ex_named || ((args.tests || args.all_targets) && ex.test) {
                            pre_roots.push(builder.example_test_unit(pkg, index, mode)?);
                        } else if args.all_targets {
                            pre_roots.push(builder.example_unit(pkg, index, mode)?);
                        }
                    }
                }
            } else if let Some(filter @ AffectedFilter::Check(_)) = &args.affected_filter {
                if !any_selector {
                    if let Some(lib) = &manifest.lib
                        && filter.contains_check(&manifest.name, CheckTargetKind::Lib, &lib.name)
                    {
                        pre_roots.push(builder.lib_unit_in(pkg, host, mode, false)?);
                    }
                    for &index in &active_bins {
                        if filter.contains_check(
                            &manifest.name,
                            CheckTargetKind::Bin,
                            &manifest.bins[index].name,
                        ) {
                            pre_roots.push(builder.bin_unit(pkg, index, mode)?);
                        }
                    }
                } else {
                    if (args.lib || args.tests || args.all_targets)
                        && let Some(lib) = &manifest.lib
                        && filter.contains_check(&manifest.name, CheckTargetKind::Lib, &lib.name)
                    {
                        pre_roots.push(builder.lib_unit_in(pkg, host, mode, false)?);
                    }
                    if let Some(lib) = &manifest.lib
                        && (args.all_targets || (args.tests && lib.test))
                        && filter.contains_check(
                            &manifest.name,
                            CheckTargetKind::LibTest,
                            &lib.name,
                        )
                    {
                        pre_roots.push(builder.lib_test_unit(pkg, mode)?);
                    }
                    for &index in &active_bins {
                        let bin_selected = args.bins
                            || args.all_targets
                            || args.bin.contains(&manifest.bins[index].name);
                        if bin_selected
                            && filter.contains_check(
                                &manifest.name,
                                CheckTargetKind::Bin,
                                &manifest.bins[index].name,
                            )
                        {
                            pre_roots.push(builder.bin_unit(pkg, index, mode)?);
                        }
                        if (args.all_targets || (args.tests && manifest.bins[index].test))
                            && filter.contains_check(
                                &manifest.name,
                                CheckTargetKind::BinTest,
                                &manifest.bins[index].name,
                            )
                        {
                            pre_roots.push(builder.bin_test_unit(pkg, index, mode)?);
                        }
                    }
                    for &index in &active_tests {
                        if ((args.tests || args.all_targets) && manifest.tests[index].test
                            || names_test(&manifest.tests[index]))
                            && filter.contains_check(
                                &manifest.name,
                                CheckTargetKind::Test,
                                &manifest.tests[index].name,
                            )
                        {
                            pre_roots.push(builder.test_unit(pkg, index, mode, &active_bins)?);
                        }
                    }
                    for &index in &active_examples {
                        if args.examples
                            || args.all_targets
                            || args.example.contains(&manifest.examples[index].name)
                        {
                            pre_roots.push(builder.example_unit(pkg, index, mode)?);
                        }
                    }
                }
            } else if !any_selector {
                if manifest.lib.is_some() {
                    // A selected proc macro is a host unit in the requested mode
                    // (cargo checks it with `--emit=dep-info,metadata`); only its
                    // uses as a dependency are forced to build.
                    pre_roots.push(builder.lib_unit_in(pkg, host, mode, false)?);
                }
                for &index in &active_bins {
                    pre_roots.push(builder.bin_unit(pkg, index, mode)?);
                }
            } else {
                if (args.lib || args.tests || args.all_targets) && manifest.lib.is_some() {
                    pre_roots.push(builder.lib_unit_in(pkg, host, mode, false)?);
                }
                if manifest
                    .lib
                    .as_ref()
                    .is_some_and(|lib| args.all_targets || (args.tests && lib.test))
                {
                    pre_roots.push(builder.lib_test_unit(pkg, mode)?);
                }
                for &index in &active_bins {
                    if args.bins
                        || args.all_targets
                        || args.bin.contains(&manifest.bins[index].name)
                    {
                        pre_roots.push(builder.bin_unit(pkg, index, mode)?);
                    }
                    if args.all_targets || (args.tests && manifest.bins[index].test) {
                        pre_roots.push(builder.bin_test_unit(pkg, index, mode)?);
                    }
                }
                for &index in &active_tests {
                    if (args.tests || args.all_targets) && manifest.tests[index].test
                        || names_test(&manifest.tests[index])
                    {
                        pre_roots.push(builder.test_unit(pkg, index, mode, &active_bins)?);
                    }
                }
                for &index in &active_examples {
                    if args.examples
                        || args.all_targets
                        || args.example.contains(&manifest.examples[index].name)
                    {
                        pre_roots.push(builder.example_unit(pkg, index, mode)?);
                    }
                }
            }
        }
    }
    pre_roots.extend(builder.clippy_scripts);
    let pre = builder.pre;
    let test_bin_deps = builder.test_bin_deps;
    share(
        packages,
        pre,
        &pre_roots,
        pre_doctests,
        &test_bin_deps,
        inputs,
        pruned_suite_ids,
    )
}

enum RustcCandidate {
    Lib { pkg: usize, host: bool },
    LibTest { pkg: usize },
    Bin { pkg: usize, index: usize },
    BinTest { pkg: usize, index: usize },
    Test { pkg: usize, index: usize },
    Example { pkg: usize, index: usize },
}

impl RustcCandidate {
    fn label(&self, packages: &[Package]) -> String {
        match *self {
            RustcCandidate::Lib { pkg, .. } => format!("{} (lib)", packages[pkg].manifest.name),
            RustcCandidate::LibTest { pkg } => {
                format!("{} (lib test)", packages[pkg].manifest.name)
            }
            RustcCandidate::Bin { pkg, index } => {
                let m = &packages[pkg].manifest;
                format!("{} (bin {})", m.name, m.bins[index].name)
            }
            RustcCandidate::BinTest { pkg, index } => {
                let m = &packages[pkg].manifest;
                format!("{} (bin {} test)", m.name, m.bins[index].name)
            }
            RustcCandidate::Test { pkg, index } => {
                let m = &packages[pkg].manifest;
                format!("{} (test {})", m.name, m.tests[index].name)
            }
            RustcCandidate::Example { pkg, index } => {
                let m = &packages[pkg].manifest;
                format!("{} (example {})", m.name, m.examples[index].name)
            }
        }
    }
}

impl Builder<'_> {
    fn intern(&mut self, key: UnitKey, for_host: bool) -> (usize, bool) {
        if let Some(&id) = self.index.get(&(key.clone(), for_host)) {
            return (id, false);
        }
        let id = self.pre.len();
        self.pre.push(PreUnit {
            key: key.clone(),
            for_host,
            deps: Vec::new(),
        });
        self.index.insert((key, for_host), id);
        (id, true)
    }

    fn compile_kind(&self, for_host: bool) -> CompileKind {
        if !self.inputs.explicit_target || for_host {
            CompileKind::Host
        } else {
            CompileKind::Target
        }
    }

    fn profile(&self, pkg: usize, for_host: bool) -> Profile {
        let mut profile = profile::resolve(
            self.inputs.profiles,
            &self.inputs.profile,
            &self.pkgs[pkg].manifest.name,
            self.pkgs[pkg].member,
            for_host,
        );
        if self.unwind {
            profile.panic = "unwind".to_string();
        }
        profile
    }

    fn extern_name(&self, pkg: usize, dep: usize, target: usize) -> String {
        dep_extern_name(self.pkgs, pkg, dep, target)
    }

    /// Active entries of one kind with a lib, as (entry, target package).
    fn edges(&self, pkg: usize, host: bool, kind: BuildDepKind) -> Vec<(usize, usize)> {
        let manifest = &self.pkgs[pkg].manifest;
        (0..manifest.deps.len())
            .filter(|&dep| manifest.deps[dep].kind == kind)
            .filter(|&dep| self.inputs.features.dep_active(self.pkgs, pkg, host, dep))
            .filter_map(|dep| self.pkgs[pkg].dep_pkgs[dep].map(|target| (dep, target)))
            .filter(|&(_, target)| self.pkgs[target].manifest.lib.is_some())
            .collect()
    }

    fn dep_lib_mode(&self, target: usize, for_host: bool, parent_mode: UnitMode) -> UnitMode {
        if for_host {
            return UnitMode::Build;
        }
        if parent_mode == UnitMode::Clippy {
            if self.pkgs[target].registry.is_some() {
                return UnitMode::Check;
            }
            if self.inputs.selected.contains(&target)
                || (!self.inputs.args.no_deps && self.pkgs[target].member)
            {
                return UnitMode::Clippy;
            }
            return UnitMode::Check;
        }
        parent_mode
    }

    fn normal_deps(&mut self, pkg: usize, host: bool, mode: UnitMode) -> Result<Vec<UnitDep>> {
        let mut deps = Vec::new();
        for (dep, target) in self.edges(pkg, host, BuildDepKind::Normal) {
            let dep_host = host || self.pkgs[target].is_proc_macro();
            let dep_mode = self.dep_lib_mode(target, dep_host, mode);
            let unit = self.lib_unit(target, dep_host, dep_mode)?;
            deps.push(UnitDep {
                unit,
                extern_name: Some(self.extern_name(pkg, dep, target)),
            });
        }
        Ok(deps)
    }

    fn dev_deps(&mut self, pkg: usize, host: bool, mode: UnitMode) -> Result<Vec<UnitDep>> {
        let mut deps = Vec::new();
        for (dep, target) in self.edges(pkg, host, BuildDepKind::Dev) {
            let dep_host = host || self.pkgs[target].is_proc_macro();
            let dep_mode = self.dep_lib_mode(target, dep_host, mode);
            let unit = self.lib_unit(target, dep_host, dep_mode)?;
            deps.push(UnitDep {
                unit,
                extern_name: Some(self.extern_name(pkg, dep, target)),
            });
        }
        Ok(deps)
    }

    fn own_lib_unit(&mut self, pkg: usize, mode: UnitMode) -> Result<usize> {
        let for_host = self.pkgs[pkg].is_proc_macro();
        let mode = if for_host { UnitMode::Build } else { mode };
        self.lib_unit_in(pkg, for_host, mode, false)
    }

    fn lib_unit(&mut self, pkg: usize, for_host: bool, mode: UnitMode) -> Result<usize> {
        let mode = if for_host { UnitMode::Build } else { mode };
        self.lib_unit_in(pkg, for_host, mode, for_host)
    }

    /// `profile_host` is false for a selected proc macro: cargo gives a root
    /// the requested profile, without the host reset.
    fn lib_unit_in(
        &mut self,
        pkg: usize,
        for_host: bool,
        mode: UnitMode,
        profile_host: bool,
    ) -> Result<usize> {
        self.lib_unit_with(pkg, for_host, mode, profile_host, None, Vec::new())
    }

    fn lib_unit_with(
        &mut self,
        pkg: usize,
        for_host: bool,
        mode: UnitMode,
        profile_host: bool,
        crate_type_override: Option<Vec<String>>,
        extra_rustc_args: Vec<String>,
    ) -> Result<usize> {
        let profile = self.profile(pkg, profile_host);
        let key = UnitKey {
            pkg,
            target: Target::Lib,
            kind: self.compile_kind(for_host),
            mode,
            profile: profile.clone(),
            features: self.inputs.features.features(pkg, for_host),
            crate_type_override,
            extra_rustc_args,
        };
        let (id, new) = self.intern(key.clone(), for_host);
        if !new {
            return Ok(id);
        }
        let mut deps = self.normal_deps(pkg, for_host, mode)?;
        if self.pkgs[pkg].has_script() {
            let run = self.run_unit(pkg, for_host, &key.features, &profile)?;
            deps.push(UnitDep {
                unit: run,
                extern_name: None,
            });
            if mode == UnitMode::Clippy {
                self.record_clippy_script(pkg, for_host, &key.features)?;
            }
        }
        self.pre[id].deps = deps;
        Ok(id)
    }

    fn bin_unit(&mut self, pkg: usize, bin: usize, mode: UnitMode) -> Result<usize> {
        self.bin_unit_with(pkg, bin, mode, Vec::new())
    }

    fn bin_unit_with(
        &mut self,
        pkg: usize,
        bin: usize,
        mode: UnitMode,
        extra_rustc_args: Vec<String>,
    ) -> Result<usize> {
        let outer = std::mem::replace(&mut self.unwind, false);
        let profile = self.profile(pkg, false);
        let key = UnitKey {
            pkg,
            target: Target::Bin(bin),
            kind: self.compile_kind(false),
            mode,
            profile: profile.clone(),
            features: self.inputs.features.features(pkg, false),
            crate_type_override: None,
            extra_rustc_args,
        };
        let (id, new) = self.intern(key.clone(), false);
        if !new {
            self.unwind = outer;
            return Ok(id);
        }
        let mut deps = Vec::new();
        if self.pkgs[pkg].has_rust_linkable_lib()
            && let Some(lib) = &self.pkgs[pkg].manifest.lib
        {
            let name = lib.name.clone();
            let unit = self.own_lib_unit(pkg, mode)?;
            deps.push(UnitDep {
                unit,
                extern_name: Some(name),
            });
        }
        deps.extend(self.normal_deps(pkg, false, mode)?);
        if self.pkgs[pkg].has_script() {
            let run = self.run_unit(pkg, false, &key.features, &profile)?;
            deps.push(UnitDep {
                unit: run,
                extern_name: None,
            });
            if mode == UnitMode::Clippy {
                self.record_clippy_script(pkg, false, &key.features)?;
            }
        }
        self.pre[id].deps = deps;
        self.unwind = outer;
        Ok(id)
    }

    fn lib_test_unit(&mut self, pkg: usize, mode: UnitMode) -> Result<usize> {
        self.lib_test_unit_with(pkg, mode, Vec::new())
    }

    fn lib_test_unit_with(
        &mut self,
        pkg: usize,
        mode: UnitMode,
        extra_rustc_args: Vec<String>,
    ) -> Result<usize> {
        let outer = std::mem::replace(&mut self.unwind, true);
        let profile = self.profile(pkg, false);
        let key = UnitKey {
            pkg,
            target: Target::LibTest,
            kind: self.compile_kind(false),
            mode,
            profile: profile.clone(),
            features: self.inputs.features.features(pkg, false),
            crate_type_override: None,
            extra_rustc_args,
        };
        let (id, new) = self.intern(key.clone(), false);
        if !new {
            self.unwind = outer;
            return Ok(id);
        }
        let mut deps = self.normal_deps(pkg, false, mode)?;
        deps.extend(self.dev_deps(pkg, false, mode)?);
        if self.pkgs[pkg].has_script() {
            let run = self.run_unit(pkg, false, &key.features, &profile)?;
            deps.push(UnitDep {
                unit: run,
                extern_name: None,
            });
            if mode == UnitMode::Clippy {
                self.record_clippy_script(pkg, false, &key.features)?;
            }
        }
        self.pre[id].deps = deps;
        self.unwind = outer;
        Ok(id)
    }

    fn bin_test_unit(&mut self, pkg: usize, bin: usize, mode: UnitMode) -> Result<usize> {
        self.bin_test_unit_with(pkg, bin, mode, Vec::new())
    }

    fn bin_test_unit_with(
        &mut self,
        pkg: usize,
        bin: usize,
        mode: UnitMode,
        extra_rustc_args: Vec<String>,
    ) -> Result<usize> {
        let outer = std::mem::replace(&mut self.unwind, true);
        let profile = self.profile(pkg, false);
        let key = UnitKey {
            pkg,
            target: Target::BinTest(bin),
            kind: self.compile_kind(false),
            mode,
            profile: profile.clone(),
            features: self.inputs.features.features(pkg, false),
            crate_type_override: None,
            extra_rustc_args,
        };
        let (id, new) = self.intern(key.clone(), false);
        if !new {
            self.unwind = outer;
            return Ok(id);
        }
        let mut deps = Vec::new();
        if self.pkgs[pkg].has_rust_linkable_lib()
            && let Some(lib) = &self.pkgs[pkg].manifest.lib
        {
            let name = lib.name.clone();
            let unit = self.own_lib_unit(pkg, mode)?;
            deps.push(UnitDep {
                unit,
                extern_name: Some(name),
            });
        }
        deps.extend(self.normal_deps(pkg, false, mode)?);
        deps.extend(self.dev_deps(pkg, false, mode)?);
        if self.pkgs[pkg].has_script() {
            let run = self.run_unit(pkg, false, &key.features, &profile)?;
            deps.push(UnitDep {
                unit: run,
                extern_name: None,
            });
            if mode == UnitMode::Clippy {
                self.record_clippy_script(pkg, false, &key.features)?;
            }
        }
        self.pre[id].deps = deps;
        self.unwind = outer;
        Ok(id)
    }

    fn test_unit(
        &mut self,
        pkg: usize,
        test: usize,
        mode: UnitMode,
        active_bins: &[usize],
    ) -> Result<usize> {
        self.test_unit_with(pkg, test, mode, active_bins, Vec::new())
    }

    fn test_unit_with(
        &mut self,
        pkg: usize,
        test: usize,
        mode: UnitMode,
        active_bins: &[usize],
        extra_rustc_args: Vec<String>,
    ) -> Result<usize> {
        let outer = std::mem::replace(&mut self.unwind, true);
        let profile = self.profile(pkg, false);
        let key = UnitKey {
            pkg,
            target: Target::Test(test),
            kind: self.compile_kind(false),
            mode,
            profile: profile.clone(),
            features: self.inputs.features.features(pkg, false),
            crate_type_override: None,
            extra_rustc_args,
        };
        let (id, new) = self.intern(key.clone(), false);
        if !new {
            self.unwind = outer;
            return Ok(id);
        }
        let mut deps = Vec::new();
        if self.pkgs[pkg].has_rust_linkable_lib()
            && let Some(lib) = &self.pkgs[pkg].manifest.lib
        {
            let name = lib.name.clone();
            let unit = self.own_lib_unit(pkg, mode)?;
            deps.push(UnitDep {
                unit,
                extern_name: Some(name),
            });
        }
        deps.extend(self.normal_deps(pkg, false, mode)?);
        deps.extend(self.dev_deps(pkg, false, mode)?);
        if self.pkgs[pkg].has_script() {
            let run = self.run_unit(pkg, false, &key.features, &profile)?;
            deps.push(UnitDep {
                unit: run,
                extern_name: None,
            });
            if mode == UnitMode::Clippy {
                self.record_clippy_script(pkg, false, &key.features)?;
            }
        }
        if mode == UnitMode::Build {
            for &bin in active_bins {
                let bin_unit = self.bin_unit(pkg, bin, UnitMode::Build)?;
                self.test_bin_deps.insert(bin_unit);
                deps.push(UnitDep {
                    unit: bin_unit,
                    extern_name: None,
                });
            }
        }
        self.pre[id].deps = deps;
        self.unwind = outer;
        Ok(id)
    }

    fn example_unit(&mut self, pkg: usize, example: usize, mode: UnitMode) -> Result<usize> {
        self.example_unit_with(pkg, example, mode, Vec::new())
    }

    fn example_unit_with(
        &mut self,
        pkg: usize,
        example: usize,
        mode: UnitMode,
        extra_rustc_args: Vec<String>,
    ) -> Result<usize> {
        self.example_target_unit(pkg, example, mode, false, extra_rustc_args)
    }

    fn example_test_unit(&mut self, pkg: usize, example: usize, mode: UnitMode) -> Result<usize> {
        self.example_target_unit(pkg, example, mode, true, Vec::new())
    }

    fn bench_unit(&mut self, pkg: usize, bench: usize, mode: UnitMode) -> Result<usize> {
        let outer = std::mem::replace(&mut self.unwind, false);
        let profile = self.profile(pkg, false);
        let key = UnitKey {
            pkg,
            target: Target::Bench(bench),
            kind: self.compile_kind(false),
            mode,
            profile: profile.clone(),
            features: self.inputs.features.features(pkg, false),
            crate_type_override: None,
            extra_rustc_args: Vec::new(),
        };
        let (id, new) = self.intern(key.clone(), false);
        if !new {
            self.unwind = outer;
            return Ok(id);
        }
        let mut deps = Vec::new();
        if self.pkgs[pkg].has_rust_linkable_lib()
            && let Some(lib) = &self.pkgs[pkg].manifest.lib
        {
            let name = lib.name.clone();
            let unit = self.own_lib_unit(pkg, mode)?;
            deps.push(UnitDep {
                unit,
                extern_name: Some(name),
            });
        }
        deps.extend(self.normal_deps(pkg, false, mode)?);
        deps.extend(self.dev_deps(pkg, false, mode)?);
        if self.pkgs[pkg].has_script() {
            let run = self.run_unit(pkg, false, &key.features, &profile)?;
            deps.push(UnitDep {
                unit: run,
                extern_name: None,
            });
        }
        self.pre[id].deps = deps;
        self.unwind = outer;
        Ok(id)
    }

    fn example_target_unit(
        &mut self,
        pkg: usize,
        example: usize,
        mode: UnitMode,
        as_test: bool,
        extra_rustc_args: Vec<String>,
    ) -> Result<usize> {
        let ex = &self.pkgs[pkg].manifest.examples[example];
        if !as_test && !ex.crate_types.iter().all(|ty| ty == "bin") {
            return Err(Error::operational(
                "conformance.target_kind",
                format!(
                    "`{}` example `{}` builds crate-type {:?}; use --via cargo",
                    self.pkgs[pkg].manifest.name, ex.name, ex.crate_types
                ),
            ));
        }
        let outer = std::mem::replace(&mut self.unwind, as_test);
        let profile = self.profile(pkg, false);
        let target = if as_test {
            Target::ExampleTest(example)
        } else {
            Target::Example(example)
        };
        let key = UnitKey {
            pkg,
            target,
            kind: self.compile_kind(false),
            mode,
            profile: profile.clone(),
            features: self.inputs.features.features(pkg, false),
            crate_type_override: None,
            extra_rustc_args,
        };
        let (id, new) = self.intern(key.clone(), false);
        if !new {
            self.unwind = outer;
            return Ok(id);
        }
        let mut deps = Vec::new();
        if self.pkgs[pkg].has_rust_linkable_lib()
            && let Some(lib) = &self.pkgs[pkg].manifest.lib
        {
            let name = lib.name.clone();
            let unit = self.own_lib_unit(pkg, mode)?;
            deps.push(UnitDep {
                unit,
                extern_name: Some(name),
            });
        }
        deps.extend(self.normal_deps(pkg, false, mode)?);
        deps.extend(self.dev_deps(pkg, false, mode)?);
        if self.pkgs[pkg].has_script() {
            let run = self.run_unit(pkg, false, &key.features, &profile)?;
            deps.push(UnitDep {
                unit: run,
                extern_name: None,
            });
            if mode == UnitMode::Clippy {
                self.record_clippy_script(pkg, false, &key.features)?;
            }
        }
        self.pre[id].deps = deps;
        self.unwind = outer;
        Ok(id)
    }

    fn doctest_plan(&mut self, pkg: usize) -> Result<PreDoctest> {
        let for_host = self.pkgs[pkg].is_proc_macro();
        let lib_unit = self.own_lib_unit(pkg, UnitMode::Build)?;
        let mut deps = self.normal_deps(pkg, for_host, UnitMode::Build)?;
        deps.extend(self.dev_deps(pkg, false, UnitMode::Build)?);
        let lib = self.pkgs[pkg]
            .manifest
            .lib
            .as_ref()
            .expect("doctest_plan requires lib");
        let crate_types = if for_host {
            vec!["proc-macro".to_string()]
        } else {
            lib.crate_types.clone()
        };
        Ok(PreDoctest {
            pkg,
            lib_unit,
            deps,
            features: self.inputs.features.features(pkg, for_host),
            edition: lib.edition.clone(),
            crate_name: lib.name.clone(),
            crate_types,
        })
    }

    fn run_unit(
        &mut self,
        pkg: usize,
        for_host: bool,
        features: &[String],
        parent: &Profile,
    ) -> Result<usize> {
        let key = UnitKey {
            pkg,
            target: Target::Run,
            kind: self.compile_kind(for_host),
            mode: UnitMode::Run,
            profile: parent.run_subset(),
            features: features.to_vec(),
            crate_type_override: None,
            extra_rustc_args: Vec::new(),
        };
        let (id, new) = self.intern(key, for_host);
        if !new {
            return Ok(id);
        }
        let compile = self.compile_unit(pkg, for_host, features)?;
        let mut deps = vec![UnitDep {
            unit: compile,
            extern_name: None,
        }];
        // `DEP_*` reaches only from direct normal dependencies with `links`.
        for (_, target) in self.edges(pkg, for_host, BuildDepKind::Normal) {
            if self.pkgs[target].manifest.links.is_none() || !self.pkgs[target].has_script() {
                continue;
            }
            let dep_host = for_host || self.pkgs[target].is_proc_macro();
            let dep_features = self.inputs.features.features(target, dep_host);
            let dep_profile = self.profile(target, dep_host);
            let unit = self.run_unit(target, dep_host, &dep_features, &dep_profile)?;
            deps.push(UnitDep {
                unit,
                extern_name: None,
            });
        }
        self.pre[id].deps = deps;
        Ok(id)
    }

    fn compile_unit(
        &mut self,
        pkg: usize,
        parent_host: bool,
        features: &[String],
    ) -> Result<usize> {
        let key = UnitKey {
            pkg,
            target: Target::BuildScript,
            kind: CompileKind::Host,
            mode: UnitMode::Build,
            profile: self.profile(pkg, true),
            features: features.to_vec(),
            crate_type_override: None,
            extra_rustc_args: Vec::new(),
        };
        let (id, new) = self.intern(key, true);
        if !new {
            return Ok(id);
        }
        let mut deps = Vec::new();
        for (dep, target) in self.edges(pkg, parent_host, BuildDepKind::Build) {
            let unit = self.lib_unit(target, true, UnitMode::Build)?;
            deps.push(UnitDep {
                unit,
                extern_name: Some(self.extern_name(pkg, dep, target)),
            });
        }
        self.pre[id].deps = deps;
        Ok(id)
    }

    fn record_clippy_script(
        &mut self,
        pkg: usize,
        parent_host: bool,
        features: &[String],
    ) -> Result<()> {
        let id = self.clippy_script_unit(pkg, parent_host, features)?;
        if !self.clippy_scripts.contains(&id) {
            self.clippy_scripts.push(id);
        }
        Ok(())
    }

    fn clippy_script_unit(
        &mut self,
        pkg: usize,
        parent_host: bool,
        features: &[String],
    ) -> Result<usize> {
        let key = UnitKey {
            pkg,
            target: Target::BuildScript,
            kind: CompileKind::Host,
            mode: UnitMode::Clippy,
            profile: self.profile(pkg, true),
            features: features.to_vec(),
            crate_type_override: None,
            extra_rustc_args: Vec::new(),
        };
        let (id, new) = self.intern(key, true);
        if !new {
            return Ok(id);
        }
        let mut deps = Vec::new();
        for (dep, target) in self.edges(pkg, parent_host, BuildDepKind::Build) {
            let unit = self.lib_unit(target, true, UnitMode::Build)?;
            deps.push(UnitDep {
                unit,
                extern_name: Some(self.extern_name(pkg, dep, target)),
            });
        }
        self.pre[id].deps = deps;
        Ok(id)
    }
}

fn dedup_deps(deps: impl Iterator<Item = UnitDep>) -> Vec<UnitDep> {
    let mut seen_units = BTreeSet::new();
    let mut seen_names = BTreeSet::new();
    let mut out = Vec::new();
    for dep in deps {
        if !seen_units.insert(dep.unit) {
            continue;
        }
        if let Some(name) = &dep.extern_name
            && !seen_names.insert(name.clone())
        {
            continue;
        }
        out.push(dep);
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ShareKey {
    key: UnitKey,
    deps: Vec<(usize, Option<String>)>,
}

fn pre_heights(pre: &[PreUnit]) -> Result<Vec<usize>> {
    let mut heights = vec![0usize; pre.len()];
    let mut state = vec![0u8; pre.len()];
    for start in 0..pre.len() {
        if state.get(start).copied() != Some(0) {
            continue;
        }
        let mut stack = vec![(start, 0usize)];
        while let Some((id, next)) = stack.pop() {
            let Some(unit) = pre.get(id) else {
                return Err(Error::invariant(
                    "engine.unit_cycle",
                    format!("out-of-range pre-unit {id}"),
                ));
            };
            if next == 0 {
                if state.get(id).copied() == Some(2) {
                    continue;
                }
                state[id] = 1;
            }
            if let Some(dep) = unit.deps.get(next) {
                stack.push((id, next + 1));
                match state.get(dep.unit).copied() {
                    None => {
                        return Err(Error::invariant(
                            "engine.unit_cycle",
                            format!("out-of-range pre-unit {}", dep.unit),
                        ));
                    }
                    Some(0) => stack.push((dep.unit, 0)),
                    Some(1) => {
                        return Err(Error::invariant(
                            "engine.unit_cycle",
                            format!("cyclic unit dependency at pre-unit {}", dep.unit),
                        ));
                    }
                    Some(_) => {}
                }
            } else {
                let mut height = 0usize;
                for dep in &unit.deps {
                    let Some(&dep_height) = heights.get(dep.unit) else {
                        return Err(Error::invariant(
                            "engine.unit_cycle",
                            format!("out-of-range pre-unit {}", dep.unit),
                        ));
                    };
                    height = height.max(dep_height.saturating_add(1));
                }
                heights[id] = height;
                state[id] = 2;
            }
        }
    }
    Ok(heights)
}

fn resolve_id(map: &[Option<usize>], pre_id: usize) -> Result<usize> {
    map.get(pre_id)
        .copied()
        .flatten()
        .ok_or_else(|| Error::invariant("engine.unit_cycle", format!("unmapped pre-unit {pre_id}")))
}

/// The sharing pass, then emit, LTO, metadata, and order.
fn share(
    packages: Vec<Package>,
    pre: Vec<PreUnit>,
    pre_roots: &[usize],
    pre_doctests: Vec<PreDoctest>,
    pre_test_bin_deps: &BTreeSet<usize>,
    inputs: &BuildInputs<'_>,
    pruned_suite_ids: Vec<String>,
) -> Result<UnitGraph> {
    let heights = pre_heights(&pre)?;
    let mut visit: Vec<usize> = (0..pre.len()).collect();
    visit.sort_by_key(|&id| {
        (
            heights[id],
            pre[id].key.profile.debuginfo_deferred,
            pre[id].for_host,
            id,
        )
    });
    let mut explicit: BTreeSet<ShareKey> = BTreeSet::new();
    let mut ids: BTreeMap<ShareKey, usize> = BTreeMap::new();
    let mut map: Vec<Option<usize>> = vec![None; pre.len()];
    let mut units: Vec<Unit> = Vec::new();
    for &id in &visit {
        let mut remapped = Vec::with_capacity(pre[id].deps.len());
        for dep in &pre[id].deps {
            remapped.push(UnitDep {
                unit: resolve_id(&map, dep.unit)?,
                extern_name: dep.extern_name.clone(),
            });
        }
        let resolved_deps = dedup_deps(remapped.into_iter());
        let mut dep_key: Vec<(usize, Option<String>)> = resolved_deps
            .iter()
            .map(|d| (d.unit, d.extern_name.clone()))
            .collect();
        dep_key.sort();

        let mut key = pre[id].key.clone();
        let deferred = key.profile.debuginfo_deferred;
        if deferred {
            key.profile.debuginfo_deferred = false;
            let probe = ShareKey {
                key: key.clone(),
                deps: dep_key.clone(),
            };
            if !explicit.contains(&probe) {
                key.profile.debuginfo = "0".to_string();
            }
        }
        let share_key = ShareKey { key, deps: dep_key };
        if !deferred {
            explicit.insert(share_key.clone());
        }

        if let Some(&existing) = ids.get(&share_key) {
            map[id] = Some(existing);
            units[existing].host_only &= pre[id].for_host;
        } else {
            let new = units.len();
            let primary = inputs.selected.contains(&share_key.key.pkg);
            let unit_key = share_key.key.clone();
            ids.insert(share_key, new);
            map[id] = Some(new);
            units.push(Unit {
                key: unit_key,
                host_only: pre[id].for_host,
                deps: resolved_deps,
                emit: "",
                lto: Lto::OnlyObject,
                metadata: String::new(),
                extra: String::new(),
                primary,
                root: false,
            });
        }
    }
    let mut roots = Vec::with_capacity(pre_roots.len());
    for &id in pre_roots {
        let root = resolve_id(&map, id)?;
        units[root].root = true;
        roots.push(root);
    }
    let mut test_bin_deps = BTreeSet::new();
    for &id in pre_test_bin_deps {
        test_bin_deps.insert(resolve_id(&map, id)?);
    }
    let mut doctests = Vec::with_capacity(pre_doctests.len());
    for dt in pre_doctests {
        let lib_unit = resolve_id(&map, dt.lib_unit)?;
        let mut deps = Vec::with_capacity(dt.deps.len());
        for dep in &dt.deps {
            deps.push(UnitDep {
                unit: resolve_id(&map, dep.unit)?,
                extern_name: dep.extern_name.clone(),
            });
        }
        doctests.push(DoctestPlan {
            pkg: dt.pkg,
            lib_unit,
            deps: dedup_deps(deps.into_iter()),
            to_link: Vec::new(),
            plugins: Vec::new(),
            features: dt.features,
            edition: dt.edition,
            crate_name: dt.crate_name,
            crate_types: dt.crate_types,
        });
    }
    let mut graph = UnitGraph {
        packages,
        units,
        order: Vec::new(),
        doctests,
        test_bin_deps,
        selected: inputs.selected.to_vec(),
        pruned_suite_ids,
    };
    check_target_names(&graph)?;
    sort_deps(&mut graph);
    validate_extern_deps(&graph)?;
    graph.order = topo(&graph);
    populate_doctest_links(&mut graph);
    for id in 0..graph.units.len() {
        graph.units[id].emit = emit(&graph, id);
    }
    lto(&mut graph, &roots)?;
    metadata(&mut graph, inputs.toolchain_id, inputs.target)?;
    Ok(graph)
}

/// The names of targets to build become parts of paths, also those from file names.
fn check_target_names(graph: &UnitGraph) -> Result<()> {
    for unit in &graph.units {
        let manifest = &graph.packages[unit.key.pkg].manifest;
        let (what, name) = match unit.key.target {
            Target::Bin(index) | Target::BinTest(index) => ("bin", &manifest.bins[index].name),
            Target::Test(index) => ("test", &manifest.tests[index].name),
            Target::Example(index) | Target::ExampleTest(index) => {
                ("example", &manifest.examples[index].name)
            }
            Target::Bench(index) => ("bench", &manifest.benches[index].name),
            _ => continue,
        };
        check_name(&manifest.dir.join("Cargo.toml"), what, name)?;
    }
    Ok(())
}

fn validate_extern_deps(graph: &UnitGraph) -> Result<()> {
    let check_dep = |dep: &UnitDep| -> Result<()> {
        if dep.extern_name.is_some() && !graph.pkg(dep.unit).has_rust_linkable_lib() {
            let pkg = graph.pkg(dep.unit);
            let types = pkg
                .manifest
                .lib
                .as_ref()
                .map(|l| l.crate_types.as_slice())
                .unwrap_or(&[]);
            return Err(Error::operational(
                "conformance.target_kind",
                format!(
                    "`{}` builds crate-type {types:?}; use --via cargo",
                    pkg.manifest.name
                ),
            ));
        }
        Ok(())
    };
    for u in &graph.units {
        for dep in &u.deps {
            check_dep(dep)?;
        }
    }
    for dt in &graph.doctests {
        for dep in &dt.deps {
            check_dep(dep)?;
        }
    }
    Ok(())
}

fn sort_unit_deps(packages: &[Package], units: &[Unit], deps: &mut [UnitDep]) {
    deps.sort_by(|a, b| {
        let ka = &units[a.unit].key;
        let kb = &units[b.unit].key;
        let pa = &packages[ka.pkg];
        let pb = &packages[kb.pkg];
        (
            &pa.manifest.name,
            &pa.manifest.version,
            &pa.source_text,
            ka,
            &a.extern_name,
            a.unit,
        )
            .cmp(&(
                &pb.manifest.name,
                &pb.manifest.version,
                &pb.source_text,
                kb,
                &b.extern_name,
                b.unit,
            ))
    });
}

/// cargo orders a unit's dependencies by package id (name, version, source).
fn sort_deps(graph: &mut UnitGraph) {
    for id in 0..graph.units.len() {
        let mut deps = std::mem::take(&mut graph.units[id].deps);
        sort_unit_deps(&graph.packages, &graph.units, &mut deps);
        graph.units[id].deps = deps;
    }
    let mut doctests = std::mem::take(&mut graph.doctests);
    for dt in &mut doctests {
        sort_unit_deps(&graph.packages, &graph.units, &mut dt.deps);
    }
    graph.doctests = doctests;
}

fn populate_doctest_links(graph: &mut UnitGraph) {
    if graph.doctests.is_empty() {
        return;
    }
    let mut unit_to_link: Vec<Vec<usize>> = vec![Vec::new(); graph.units.len()];
    for &unit in &graph.order {
        let mut list = Vec::new();
        let mut seen = BTreeSet::new();
        let u = &graph.units[unit];
        if u.key.target != Target::BuildScript
            && u.key.target != Target::Run
            && let Some(run) = graph.own_run(unit)
            && seen.insert(run)
        {
            list.push(run);
        }
        for dep in &u.deps {
            let d = dep.unit;
            if !graph.target_for_host(d) && graph.units[d].key.target == Target::Lib {
                for &run in &unit_to_link[d] {
                    if seen.insert(run) {
                        list.push(run);
                    }
                }
            }
        }
        unit_to_link[unit] = list;
    }
    let mut doctests = std::mem::take(&mut graph.doctests);
    for dt in &mut doctests {
        let mut seen_link = BTreeSet::new();
        let mut seen_plug = BTreeSet::new();
        if graph.target_for_host(dt.lib_unit) {
            if let Some(run) = graph.own_run(dt.lib_unit)
                && seen_link.insert(run)
            {
                dt.to_link.push(run);
            }
            for &run in &unit_to_link[dt.lib_unit] {
                if seen_plug.insert(run) {
                    dt.plugins.push(run);
                }
            }
        } else {
            for &run in &unit_to_link[dt.lib_unit] {
                if seen_link.insert(run) {
                    dt.to_link.push(run);
                }
            }
        }
        for dep in &dt.deps {
            let d = dep.unit;
            if graph.target_for_host(d) {
                for &run in &unit_to_link[d] {
                    if seen_plug.insert(run) {
                        dt.plugins.push(run);
                    }
                }
            } else if graph.units[d].key.target == Target::Lib {
                for &run in &unit_to_link[d] {
                    if seen_link.insert(run) {
                        dt.to_link.push(run);
                    }
                }
            }
        }
    }
    graph.doctests = doctests;
}

fn topo(graph: &UnitGraph) -> Vec<usize> {
    let mut order = Vec::with_capacity(graph.units.len());
    let mut state = vec![0u8; graph.units.len()];
    for start in 0..graph.units.len() {
        let mut stack = vec![(start, 0usize)];
        while let Some((id, next)) = stack.pop() {
            if next == 0 {
                if state[id] != 0 {
                    continue;
                }
                state[id] = 1;
            }
            if let Some(dep) = graph.units[id].deps.get(next) {
                stack.push((id, next + 1));
                if state[dep.unit] == 0 {
                    stack.push((dep.unit, 0));
                }
            } else {
                state[id] = 2;
                order.push(id);
            }
        }
    }
    order
}

fn emit(graph: &UnitGraph, id: usize) -> &'static str {
    let key = &graph.units[id].key;
    match (key.target, key.mode) {
        (Target::Run, _) => "",
        (_, UnitMode::Check | UnitMode::Clippy) => "dep-info,metadata",
        (Target::Lib, _) if graph.is_pure_rlib(id) => "dep-info,metadata,link",
        _ => "dep-info,link",
    }
}

fn is_test_unit(target: Target) -> bool {
    matches!(
        target,
        Target::LibTest | Target::BinTest(_) | Target::Test(_) | Target::ExampleTest(_)
    )
}

/// cargo 1.100.1's `lto::generate`, over the final graph.
fn lto(graph: &mut UnitGraph, roots: &[usize]) -> Result<()> {
    let mut map: BTreeMap<usize, Lto> = BTreeMap::new();
    for &root in roots {
        let lto = match graph.units[root].key.profile.lto {
            LtoSetting::False => Lto::OnlyObject,
            LtoSetting::Off => Lto::Off,
            _ if is_test_unit(graph.units[root].key.target) => Lto::Off,
            _ => {
                if graph.target_for_host(root) {
                    Lto::OnlyObject
                } else if needs_object(graph, root) {
                    Lto::ObjectAndBitcode
                } else {
                    Lto::OnlyBitcode
                }
            }
        };
        calculate(graph, &mut map, root, lto);
    }
    for dt in &graph.doctests {
        let dt_lto = match graph.units[dt.lib_unit].key.profile.lto {
            LtoSetting::False => Lto::OnlyObject,
            LtoSetting::Off | LtoSetting::True | LtoSetting::Fat | LtoSetting::Thin => Lto::Off,
        };
        calculate(graph, &mut map, dt.lib_unit, dt_lto);
        for dep in &dt.deps {
            calculate(graph, &mut map, dep.unit, Lto::OnlyObject);
        }
    }
    for (id, value) in map {
        graph.units[id].lto = value;
    }
    Ok(())
}

/// A unit whose crate type needs object code: everything except a pure rlib.
fn needs_object(graph: &UnitGraph, id: usize) -> bool {
    !graph.is_pure_rlib(id)
}

/// Bins, build scripts, and pure root cdylib/staticlib units take part in LTO themselves.
fn lto_eligible(graph: &UnitGraph, id: usize) -> bool {
    match graph.units[id].key.target {
        Target::Bin(_) | Target::Example(_) | Target::Bench(_) | Target::BuildScript => true,
        Target::Lib => {
            graph.units[id].root
                && !graph.has_rlib(id)
                && (graph.has_cdylib(id) || graph.has_staticlib(id))
        }
        _ => false,
    }
}

fn calculate(graph: &UnitGraph, map: &mut BTreeMap<usize, Lto>, id: usize, parent: Lto) {
    let lto = if graph.target_for_host(id) {
        Lto::OnlyObject
    } else if is_test_unit(graph.units[id].key.target) {
        match graph.units[id].key.profile.lto {
            LtoSetting::False => Lto::OnlyObject,
            LtoSetting::Off | LtoSetting::True | LtoSetting::Fat | LtoSetting::Thin => Lto::Off,
        }
    } else if lto_eligible(graph, id) {
        match graph.units[id].key.profile.lto {
            LtoSetting::Fat => Lto::Run(Some("fat")),
            LtoSetting::Thin => Lto::Run(Some("thin")),
            LtoSetting::Off => Lto::Off,
            LtoSetting::True => Lto::Run(None),
            LtoSetting::False => Lto::OnlyObject,
        }
    } else {
        match (&parent, needs_object(graph, id)) {
            (Lto::Run(_), false) => Lto::OnlyBitcode,
            (Lto::Run(_), true) | (Lto::OnlyBitcode, true) => Lto::ObjectAndBitcode,
            (Lto::Off, _) => Lto::OnlyObject,
            (_, false) | (Lto::OnlyObject, true) | (Lto::ObjectAndBitcode, true) => parent,
        }
    };
    let merged = match map.get(&id) {
        None => lto,
        Some(existing) => {
            let result = match (&lto, existing) {
                (Lto::OnlyBitcode, Lto::OnlyBitcode) => Lto::OnlyBitcode,
                (Lto::OnlyObject, Lto::OnlyObject) => Lto::OnlyObject,
                (Lto::Run(s), _) | (_, Lto::Run(s)) => Lto::Run(*s),
                (Lto::Off, _) | (_, Lto::Off) => Lto::Off,
                (Lto::ObjectAndBitcode, _) | (_, Lto::ObjectAndBitcode) => Lto::ObjectAndBitcode,
                (Lto::OnlyObject, Lto::OnlyBitcode) | (Lto::OnlyBitcode, Lto::OnlyObject) => {
                    Lto::ObjectAndBitcode
                }
            };
            if &result == existing {
                return;
            }
            result
        }
    };
    map.insert(id, merged.clone());
    let deps: Vec<usize> = graph.units[id].deps.iter().map(|dep| dep.unit).collect();
    for dep in deps {
        calculate(graph, map, dep, merged.clone());
    }
}

/// `-C metadata` and `-C extra-filename`: 16 hex each over the unit's
/// package, target, compile kind, effective triple, mode, resolved profile,
/// features, toolchain, and its dependencies' metadata, plus the crate types
/// of a dependency lib that emits other ones than its manifest declares (a
/// `cdylib` is built for a root only): the same lib as a root is another
/// artifact. Refuses a collision
/// between distinct identities.
fn metadata(graph: &mut UnitGraph, toolchain_id: &str, target_triple: &str) -> Result<()> {
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for position in 0..graph.order.len() {
        let id = graph.order[position];
        let key = &graph.units[id].key;
        let pkg = &graph.packages[key.pkg];
        let target = match key.target {
            Target::Lib => "lib".to_string(),
            Target::Bin(index) => format!("bin:{}", pkg.manifest.bins[index].name),
            Target::BuildScript => "build-script".to_string(),
            Target::Run => "run".to_string(),
            Target::LibTest => "lib-test".to_string(),
            Target::BinTest(index) => format!("bin-test:{}", pkg.manifest.bins[index].name),
            Target::Test(index) => format!("test:{}", pkg.manifest.tests[index].name),
            Target::Example(index) => format!("example:{}", pkg.manifest.examples[index].name),
            Target::ExampleTest(index) => {
                format!("example-test:{}", pkg.manifest.examples[index].name)
            }
            Target::Bench(index) => format!("bench:{}", pkg.manifest.benches[index].name),
        };
        let effective_triple = match key.kind {
            CompileKind::Host => xqua_eco_rust::HOST_TRIPLE,
            CompileKind::Target => target_triple,
        };
        let mut dep_meta: Vec<&str> = graph.units[id]
            .deps
            .iter()
            .map(|dep| graph.units[dep.unit].metadata.as_str())
            .collect();
        dep_meta.sort();
        let profile = format!("{:?}", key.profile.identity());
        let features = key.features.join(",");
        let version = if pkg.registry.is_some() {
            pkg.manifest.version.to_string()
        } else {
            "path".to_string()
        };
        let deps = dep_meta.join(",");
        let narrowed = pkg.manifest.lib.as_ref().and_then(|lib| {
            let own = key.target == Target::Lib && !graph.units[id].root && !pkg.is_proc_macro();
            let types = graph.effective_crate_types(id);
            (own && types != lib.crate_types).then(|| keys::canon(&types))
        });
        let mut fields: Vec<&[u8]> = vec![
            pkg.manifest.name.as_bytes(),
            version.as_bytes(),
            pkg.source_text.as_bytes(),
            target.as_bytes(),
            key.kind.as_str().as_bytes(),
            effective_triple.as_bytes(),
            key.mode.as_str().as_bytes(),
            profile.as_bytes(),
            features.as_bytes(),
            toolchain_id.as_bytes(),
            deps.as_bytes(),
        ];
        if let Some(types) = &narrowed {
            fields.push(b"crate-types");
            fields.push(types);
        }
        let (meta, extra) = if key.crate_type_override.is_none() && key.extra_rustc_args.is_empty()
        {
            (
                hex_trunc(&hash("xqua/rustc-meta/v1", &fields), 8),
                hex_trunc(&hash("xqua/rustc-extra/v1", &fields), 8),
            )
        } else {
            let override_bytes = keys::canon(&(&key.crate_type_override, &key.extra_rustc_args));
            fields.push(b"rustc-override");
            fields.push(&override_bytes);
            (
                hex_trunc(&hash("xqua/rustc-meta/v1", &fields), 8),
                hex_trunc(&hash("xqua/rustc-extra/v1", &fields), 8),
            )
        };
        check_collision(&mut seen, &meta, id)?;
        graph.units[id].metadata = meta;
        graph.units[id].extra = extra;
    }
    Ok(())
}

pub(crate) fn check_collision(
    seen: &mut BTreeMap<String, usize>,
    meta: &str,
    id: usize,
) -> Result<()> {
    if let Some(&other) = seen.get(meta)
        && other != id
    {
        return Err(Error::invariant(
            "engine.metadata_collision",
            format!("two distinct units share -C metadata={meta}"),
        ));
    }
    seen.insert(meta.to_string(), id);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{self, Kit};

    fn units_of(graph: &UnitGraph, name: &str, target: Target) -> Vec<usize> {
        (0..graph.units.len())
            .filter(|&u| graph.pkg(u).manifest.name == name && graph.units[u].key.target == target)
            .collect()
    }

    /// `app` (lib, bin, build script) with `shared` as a normal and a build
    /// dependency, `hostonly` (with a build script) as a build dependency.
    fn kit(tag: &str) -> Kit {
        let mut kit = Kit::new(tag);
        kit.pkg(
            "app",
            true,
            "[features]\ndefault = [\"a\"]\na = []\n\
             [dependencies]\nshared = { path = \"../shared\" }\n\
             [build-dependencies]\nshared = { path = \"../shared\" }\nhostonly = { path = \"../hostonly\" }\n",
            &[
                ("src/lib.rs", ""),
                ("src/main.rs", "fn main() {}\n"),
                ("build.rs", "fn main() {}\n"),
            ],
        )
        .pkg("shared", false, "", &[])
        .pkg(
            "hostonly",
            false,
            "",
            &[("src/lib.rs", ""), ("build.rs", "fn main() {}\n")],
        );
        kit
    }

    #[test]
    fn test_script_features() {
        let kit = kit("script-features");
        let (graph, _) = testkit::graph(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Dev,
            Mode::Check,
        )
        .unwrap();
        let lib = units_of(&graph, "app", Target::Lib);
        assert_eq!(lib.len(), 1);
        let features = graph.units[lib[0]].key.features.clone();
        assert_eq!(features, ["a", "default"]);
        for target in [Target::BuildScript, Target::Run] {
            let units = units_of(&graph, "app", target);
            assert_eq!(units.len(), 1, "{target:?}");
            assert_eq!(graph.units[units[0]].key.features, features, "{target:?}");
        }
        // The run executes the compiled script and feeds the lib.
        let run = units_of(&graph, "app", Target::Run)[0];
        assert_eq!(
            graph.script_compile(run),
            units_of(&graph, "app", Target::BuildScript)[0]
        );
        assert_eq!(graph.own_run(lib[0]), Some(run));
    }

    #[test]
    fn test_deferred_debuginfo() {
        let kit = kit("deferred-debuginfo");
        // Dev build: the host copy of `shared` differs only by its deferred
        // debuginfo, so it becomes the target unit (debuginfo 2).
        let (dev, _) = testkit::graph(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Dev,
            Mode::Build,
        )
        .unwrap();
        let shared = units_of(&dev, "shared", Target::Lib);
        assert_eq!(shared.len(), 1, "host and target copies merge");
        assert_eq!(dev.units[shared[0]].key.profile.debuginfo, "2");
        assert!(!dev.units[shared[0]].host_only);
        // A host-only unit has no equal to merge into: debuginfo 0, also for
        // its build-script run.
        let hostonly = units_of(&dev, "hostonly", Target::Lib);
        assert_eq!(hostonly.len(), 1);
        assert_eq!(dev.units[hostonly[0]].key.profile.debuginfo, "0");
        assert!(dev.units[hostonly[0]].host_only);
        let run = units_of(&dev, "hostonly", Target::Run);
        assert_eq!(dev.units[run[0]].key.profile.debuginfo, "0");
        // The target lib's run keeps the lib's explicit debuginfo.
        let app_run = units_of(&dev, "app", Target::Run);
        assert_eq!(dev.units[app_run[0]].key.profile.debuginfo, "2");
        // No unit keeps a deferred value after the sharing pass.
        assert!(dev.units.iter().all(|u| !u.key.profile.debuginfo_deferred));
        // Release: opt-level differs (3 versus the host reset 0), so the host
        // copy stays separate and gets debuginfo 0.
        let (release, _) = testkit::graph(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Release,
            Mode::Build,
        )
        .unwrap();
        let shared = units_of(&release, "shared", Target::Lib);
        assert_eq!(shared.len(), 2);
        let mut opts: Vec<(&str, &str)> = shared
            .iter()
            .map(|&u| {
                let p = &release.units[u].key.profile;
                (p.opt_level.as_str(), p.debuginfo.as_str())
            })
            .collect();
        opts.sort();
        assert_eq!(opts, [("0", "0"), ("3", "0")]);
    }

    #[test]
    fn test_lto_shape() {
        // Release, lto = true: the bin runs LTO, its rlib deps are bitcode
        // only, host units are object only.
        let mut profiles = Profiles::default();
        profiles.release.lto = Some(xqua_eco_rust::build_manifest::Lto::True);
        let kit = kit("lto-shape");
        let (graph, _) = testkit::graph(
            kit.load(),
            &["app"],
            &profiles,
            ProfileName::Release,
            Mode::Build,
        )
        .unwrap();
        let bin = units_of(&graph, "app", Target::Bin(0))[0];
        assert_eq!(graph.units[bin].lto, Lto::Run(None));
        let target_shared = units_of(&graph, "shared", Target::Lib)
            .into_iter()
            .find(|&u| !graph.units[u].host_only)
            .unwrap();
        assert_eq!(graph.units[target_shared].lto, Lto::OnlyBitcode);
        for &u in &units_of(&graph, "app", Target::BuildScript) {
            assert_eq!(graph.units[u].lto, Lto::OnlyObject);
        }
        for &u in &units_of(&graph, "hostonly", Target::Lib) {
            assert_eq!(graph.units[u].lto, Lto::OnlyObject);
        }
        // lto = "fat" names the kind.
        profiles.release.lto = Some(xqua_eco_rust::build_manifest::Lto::Fat);
        let (graph, _) = testkit::graph(
            kit.load(),
            &["app"],
            &profiles,
            ProfileName::Release,
            Mode::Build,
        )
        .unwrap();
        let bin = units_of(&graph, "app", Target::Bin(0))[0];
        assert_eq!(graph.units[bin].lto, Lto::Run(Some("fat")));
        // lto = "thin" names the kind.
        profiles.release.lto = Some(xqua_eco_rust::build_manifest::Lto::Thin);
        let (graph, _) = testkit::graph(
            kit.load(),
            &["app"],
            &profiles,
            ProfileName::Release,
            Mode::Build,
        )
        .unwrap();
        let bin = units_of(&graph, "app", Target::Bin(0))[0];
        assert_eq!(graph.units[bin].lto, Lto::Run(Some("thin")));
        // Dev with lto: `shared` is one merged unit reached as bitcode from the
        // bin and as object code from the build script, so it builds both
        // object and bitcode cleanly.
        let mut dev = Profiles::default();
        dev.dev.lto = Some(xqua_eco_rust::build_manifest::Lto::True);
        let (dev_graph, _) =
            testkit::graph(kit.load(), &["app"], &dev, ProfileName::Dev, Mode::Build).unwrap();
        let shared = units_of(&dev_graph, "shared", Target::Lib)[0];
        assert_eq!(dev_graph.units[shared].lto, Lto::ObjectAndBitcode);
        // lto = "off" never refuses.
        dev.dev.lto = Some(xqua_eco_rust::build_manifest::Lto::Off);
        testkit::graph(kit.load(), &["app"], &dev, ProfileName::Dev, Mode::Build).unwrap();
    }

    #[test]
    fn test_metadata_collision() {
        let kit = kit("metadata");
        let (check, _) = testkit::graph(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Dev,
            Mode::Check,
        )
        .unwrap();
        let (build, _) = testkit::graph(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Dev,
            Mode::Build,
        )
        .unwrap();
        for graph in [&check, &build] {
            let mut seen = BTreeSet::new();
            for unit in &graph.units {
                for value in [&unit.metadata, &unit.extra] {
                    assert_eq!(value.len(), 16, "{value}");
                    assert!(value.bytes().all(|b| b.is_ascii_hexdigit()));
                }
                assert!(seen.insert(unit.metadata.clone()), "metadata is injective");
                assert_ne!(unit.metadata, unit.extra);
            }
        }
        // Check and build differ for a target unit; a build-script compile
        // without build-dependencies is the same in both. `app`'s
        // script is not: its build-dependency `shared` merges with the target
        // unit only in build mode (deferred debuginfo), as in cargo.
        let meta = |graph: &UnitGraph, pkg: &str, target: Target| {
            graph.units[units_of(graph, pkg, target)[0]]
                .metadata
                .clone()
        };
        assert_ne!(
            meta(&check, "app", Target::Lib),
            meta(&build, "app", Target::Lib)
        );
        assert_eq!(
            meta(&check, "hostonly", Target::BuildScript),
            meta(&build, "hostonly", Target::BuildScript)
        );
        // A forced collision between two distinct units is refused; the same
        // unit seen twice is not a collision.
        let mut seen = BTreeMap::new();
        check_collision(&mut seen, "0123456789abcdef", 1).unwrap();
        check_collision(&mut seen, "0123456789abcdef", 1).unwrap();
        let error = check_collision(&mut seen, "0123456789abcdef", 2).unwrap_err();
        assert_eq!(error.code, "engine.metadata_collision");
    }

    #[test]
    fn test_metadata_shared_between_build_and_test_profiles() {
        let kit = kit("metadata-test-profile");
        let shared_meta = |profiles: &Profiles, name: ProfileName, mode: Mode| {
            let (graph, _) = testkit::graph(kit.load(), &["app"], profiles, name, mode).unwrap();
            let metas: BTreeSet<String> = units_of(&graph, "shared", Target::Lib)
                .into_iter()
                .chain(units_of(&graph, "hostonly", Target::Run))
                .map(|u| graph.units[u].metadata.clone())
                .collect();
            assert!(metas.len() >= 2, "{metas:?}");
            metas
        };
        use ProfileName::{Bench, Dev, Release, Test};
        let plain = Profiles::default();
        let dev = shared_meta(&plain, Dev, Mode::Build);
        let release = shared_meta(&plain, Release, Mode::Build);
        assert_eq!(dev, shared_meta(&plain, Test, Mode::Test));
        assert_eq!(release, shared_meta(&plain, Bench, Mode::Test));
        assert_ne!(dev, release);
        // Any setting of its own splits the test profile again.
        let mut own = Profiles::default();
        own.test.opt_level = Some("1".into());
        assert_ne!(dev, shared_meta(&own, Test, Mode::Test));
        // LTO flags depend on the root kind, so the names stay apart.
        let mut fat = Profiles::default();
        fat.release.lto = Some(xqua_eco_rust::build_manifest::Lto::Fat);
        assert_ne!(
            shared_meta(&fat, Release, Mode::Build),
            shared_meta(&fat, Bench, Mode::Test)
        );
    }

    /// `panic = "abort"` as in cargo 1.100.1 (`--unit-graph`): test targets and
    /// what they link unwind, the bins of an integration test do not, and a
    /// dependency of both is two units.
    #[test]
    fn test_panic_abort_is_ignored_for_tests() {
        let mut kit = Kit::new("panic-abort");
        kit.pkg(
            "app",
            true,
            "[dependencies]\ndep = { path = \"../dep\" }\n",
            &[
                ("src/lib.rs", ""),
                ("src/main.rs", "fn main() {}\n"),
                ("tests/it.rs", ""),
            ],
        )
        .pkg("dep", false, "", &[]);
        let abort = Profiles {
            dev: xqua_eco_rust::build_manifest::ProfileToml {
                panic: Some("abort".into()),
                ..Default::default()
            },
            ..Profiles::default()
        };
        let units = |text: &str, profiles: &Profiles| {
            let argv: Vec<String> = text.split_whitespace().map(str::to_string).collect();
            let args = crate::parse_engine_argv(&argv).unwrap().unwrap();
            let name = if args.mode == Mode::Test {
                ProfileName::Test
            } else {
                ProfileName::Dev
            };
            let (g, _) = testkit::graph_args(kit.load(), &["app"], profiles, name, &args).unwrap();
            let mut out: Vec<String> = g
                .units
                .iter()
                .enumerate()
                .map(|(id, unit)| format!("{} {}", g.label(id), unit.key.profile.panic))
                .collect();
            out.sort();
            out
        };
        let both = [
            "app 0.1.0 (bin app test) unwind",
            "app 0.1.0 (bin app) abort",
            "app 0.1.0 (lib test) unwind",
            "app 0.1.0 (lib) abort",
            "app 0.1.0 (lib) unwind",
            "app 0.1.0 (test it) unwind",
            "dep 0.1.0 (lib) abort",
            "dep 0.1.0 (lib) unwind",
        ];
        assert_eq!(units("xqua test", &abort), both);
        assert_eq!(units("xqua build --all-targets", &abort), both);
        assert_eq!(
            units("xqua test --lib", &abort),
            ["app 0.1.0 (lib test) unwind", "dep 0.1.0 (lib) unwind"]
        );
        assert_eq!(
            units("xqua check --tests", &abort),
            [
                "app 0.1.0 (bin app test) unwind",
                "app 0.1.0 (lib test) unwind",
                "app 0.1.0 (lib) unwind",
                "app 0.1.0 (test it) unwind",
                "dep 0.1.0 (lib) unwind",
            ]
        );
        assert_eq!(
            units("xqua build", &abort),
            [
                "app 0.1.0 (bin app) abort",
                "app 0.1.0 (lib) abort",
                "dep 0.1.0 (lib) abort",
            ]
        );
        // Without the setting every lib stays one unit.
        assert_eq!(units("xqua test", &Profiles::default()).len(), 6);
    }

    /// `test = false` as in cargo 1.100.1 (`--unit-graph`): the target is left
    /// out of a plain `test` and of `--tests`, but runs when it is named.
    /// `--all-targets` leaves out only integration tests.
    #[test]
    fn test_disabled_test_targets_run_only_when_named() {
        let mut kit = Kit::new("test-false");
        kit.pkg(
            "app",
            true,
            "[lib]\ntest = false\n[[bin]]\nname = \"b\"\npath = \"src/main.rs\"\ntest = false\n\
             [[test]]\nname = \"gui\"\ntest = false\n",
            &[
                ("src/lib.rs", ""),
                ("src/main.rs", "fn main() {}\n"),
                ("tests/gui.rs", ""),
                ("tests/it.rs", ""),
            ],
        );
        for (argv, want) in [
            ("test", &["test it"][..]),
            ("test --tests", &["test it"]),
            ("test --lib", &["lib test"]),
            ("test --bins", &["bin b test"]),
            ("test --bin b", &["bin b test"]),
            ("test --test gui", &["test gui"]),
            ("test --all-targets", &["bin b test", "lib test", "test it"]),
            ("check --tests", &["test it"]),
            ("check --test gui", &["test gui"]),
            (
                "build --all-targets",
                &["bin b test", "lib test", "test it"],
            ),
        ] {
            let args: Vec<String> = format!("xqua {argv}")
                .split_whitespace()
                .map(str::to_string)
                .collect();
            let args = crate::parse_engine_argv(&args).unwrap().unwrap();
            let (g, _) = testkit::graph_args(
                kit.load(),
                &["app"],
                &Profiles::default(),
                ProfileName::Dev,
                &args,
            )
            .unwrap();
            let mut tests: Vec<String> = (0..g.units.len())
                .map(|id| g.label(id))
                .filter(|label| label.contains("test"))
                .map(|label| label.replace("app 0.1.0 (", "").replace(')', ""))
                .collect();
            tests.sort();
            assert_eq!(tests, want, "{argv}");
        }
    }

    /// Examples with `test = true` are tests, also of `--tests`, but not of
    /// `--test <name>`, and they get no bins. Others stay out.
    #[test]
    fn test_tested_examples_are_tests() {
        let mut kit = Kit::new("test-examples");
        kit.pkg(
            "app",
            true,
            "[[example]]\nname = \"it\"\ntest = true\n\
             [[example]]\nname = \"lib-like\"\npath = \"examples/x/test.rs\"\ncrate-type = [\"lib\"]\ntest = true\n\
             [[example]]\nname = \"plain\"\n",
            &[
                ("src/main.rs", "fn main() {}\n"),
                ("tests/it.rs", ""),
                ("examples/it.rs", ""),
                ("examples/x/test.rs", ""),
                ("examples/plain.rs", ""),
            ],
        );
        let tests = |argv: &str| -> Result<Vec<(String, bool)>> {
            let args: Vec<String> = argv.split_whitespace().map(str::to_string).collect();
            let args = crate::parse_engine_argv(&args).unwrap().unwrap();
            let (g, _) = testkit::graph_args(
                kit.load(),
                &["app"],
                &Profiles::default(),
                ProfileName::Test,
                &args,
            )?;
            let mut out: Vec<(String, bool)> = (0..g.units.len())
                .filter(|&id| {
                    matches!(
                        g.units[id].key.target,
                        Target::Test(_) | Target::ExampleTest(_)
                    )
                })
                .map(|id| (g.label(id), !g.units[id].deps.is_empty()))
                .collect();
            out.sort();
            Ok(out)
        };
        let row = |name: &str, bins: bool| (format!("app 0.1.0 ({name})"), bins);
        let all = [
            row("example it test", false),
            row("example lib-like test", false),
            row("test it", true),
        ];
        assert_eq!(tests("xqua test").unwrap(), all);
        assert_eq!(tests("xqua test --tests").unwrap(), all);
        assert_eq!(
            tests("xqua test --test it").unwrap(),
            [row("test it", true)]
        );
        assert_eq!(
            tests("xqua test --test lib-like").unwrap_err().code,
            "build.target_not_found"
        );
    }

    #[test]
    fn test_test_units_graph_and_lto() {
        let mut kit = Kit::new("test-units-lto");
        kit.pkg(
            "app",
            true,
            "[dependencies]\nshared = { path = \"../shared\" }\n\
             [dev-dependencies]\nshared = { path = \"../shared\" }\ndevonly = { path = \"../devonly\" }\n",
            &[
                ("src/lib.rs", ""),
                ("src/main.rs", "fn main() {}\n"),
                ("tests/it.rs", ""),
            ],
        )
        .pkg("shared", false, "", &[])
        .pkg("devonly", false, "", &[]);

        let parse = |text: &str| {
            let argv: Vec<String> = text.split_whitespace().map(str::to_string).collect();
            crate::parse_engine_argv(&argv).unwrap().unwrap()
        };

        // 1. Test mode default: Lib, Bin, LibTest, BinTest, Test, DoctestPlan;
        //    Lib never depends on devonly; Test -> Bin non-extern edge + test_bin_deps;
        //    `shared` appears at most once in `--extern` deps.
        let (g, _) = testkit::graph_args(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Test,
            &parse("xqua test"),
        )
        .unwrap();
        let lib = units_of(&g, "app", Target::Lib)[0];
        let bin = units_of(&g, "app", Target::Bin(0))[0];
        let lib_test = units_of(&g, "app", Target::LibTest)[0];
        let bin_test = units_of(&g, "app", Target::BinTest(0))[0];
        let it = units_of(&g, "app", Target::Test(0))[0];
        let devonly = units_of(&g, "devonly", Target::Lib)[0];
        assert!(g.units[lib].deps.iter().all(|d| d.unit != devonly));
        assert!(g.units[lib_test].deps.iter().any(|d| d.unit == devonly));
        assert!(g.units[bin_test].deps.iter().any(|d| d.unit == devonly));
        assert!(g.units[it].deps.iter().any(|d| d.unit == devonly));
        assert!(
            g.units[it]
                .deps
                .iter()
                .any(|d| d.unit == bin && d.extern_name.is_none()),
            "Test(0) carries non-extern edge to Bin(0) in Test mode"
        );
        assert!(g.test_bin_deps.contains(&bin));
        let extern_names: Vec<&str> = g.units[lib_test]
            .deps
            .iter()
            .filter_map(|d| d.extern_name.as_deref())
            .collect();
        assert_eq!(
            extern_names.iter().filter(|&&n| n == "shared").count(),
            1,
            "deduplicated --extern shared: {extern_names:?}"
        );
        assert_eq!(g.doctests.len(), 1);
        assert_eq!(g.doctests[0].lib_unit, lib);
        let dt_externs: Vec<&str> = g.doctests[0]
            .deps
            .iter()
            .filter_map(|d| d.extern_name.as_deref())
            .collect();
        assert_eq!(
            dt_externs.iter().filter(|&&n| n == "shared").count(),
            1,
            "doctest deduplicated --extern shared: {dt_externs:?}"
        );
        // Distinct metadata across all 5 target kinds.
        let metas: BTreeSet<&str> = [lib, bin, lib_test, bin_test, it]
            .iter()
            .map(|&u| g.units[u].metadata.as_str())
            .collect();
        assert_eq!(metas.len(), 5);
        // Default dev LTO for test units is OnlyObject.
        assert_eq!(g.units[lib_test].lto, Lto::OnlyObject);
        assert_eq!(g.units[it].lto, Lto::OnlyObject);

        // 2. Check mode with --tests: NO Test -> Bin edge and empty test_bin_deps.
        let (check_g, _) = testkit::graph_args(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Dev,
            &parse("xqua check --tests"),
        )
        .unwrap();
        let check_it = units_of(&check_g, "app", Target::Test(0))[0];
        assert!(check_g.test_bin_deps.is_empty());
        assert!(units_of(&check_g, "app", Target::Bin(0)).is_empty());
        assert!(
            check_g.units[check_it]
                .deps
                .iter()
                .all(|d| d.extern_name.is_some())
        );

        // 3. LTO fat in `xqua test --release`: test units get Lto::Off, Bin gets
        //    Lto::Run("fat"), and shared non-host rlib resolves to ObjectAndBitcode
        //    without triggering conformance.lto_shape.
        let mut profiles = Profiles::default();
        profiles.release.lto = Some(xqua_eco_rust::build_manifest::Lto::Fat);
        let (rel_g, _) = testkit::graph_args(
            kit.load(),
            &["app"],
            &profiles,
            ProfileName::Bench,
            &parse("xqua test --release"),
        )
        .unwrap();
        let rel_bin = units_of(&rel_g, "app", Target::Bin(0))[0];
        let rel_lib_test = units_of(&rel_g, "app", Target::LibTest)[0];
        let rel_it = units_of(&rel_g, "app", Target::Test(0))[0];
        let rel_shared = units_of(&rel_g, "shared", Target::Lib)[0];
        assert_eq!(rel_g.units[rel_bin].lto, Lto::Run(Some("fat")));
        assert_eq!(rel_g.units[rel_lib_test].lto, Lto::Off);
        assert_eq!(rel_g.units[rel_it].lto, Lto::Off);
        assert_eq!(rel_g.units[rel_shared].lto, Lto::ObjectAndBitcode);

        // 4. `xqua test --release --doc` with `lto = "fat"` propagates object-code
        //    demand into DoctestPlan's `lib_unit` and `deps`.
        let (doc_g, _) = testkit::graph_args(
            kit.load(),
            &["app"],
            &profiles,
            ProfileName::Bench,
            &parse("xqua test --release --doc"),
        )
        .unwrap();
        assert_eq!(doc_g.doctests.len(), 1);
        let doc_lib = doc_g.doctests[0].lib_unit;
        let doc_shared = units_of(&doc_g, "shared", Target::Lib)[0];
        let doc_devonly = units_of(&doc_g, "devonly", Target::Lib)[0];
        assert_eq!(doc_g.units[doc_lib].lto, Lto::ObjectAndBitcode);
        assert_eq!(doc_g.units[doc_shared].lto, Lto::ObjectAndBitcode);
        assert_eq!(doc_g.units[doc_devonly].lto, Lto::OnlyObject);

        // 5. Target selection and `build.target_not_found`.
        let (lib_only, _) = testkit::graph_args(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Test,
            &parse("xqua test --lib"),
        )
        .unwrap();
        assert_eq!(units_of(&lib_only, "app", Target::LibTest).len(), 1);
        assert!(units_of(&lib_only, "app", Target::Lib).is_empty());
        assert!(lib_only.doctests.is_empty());

        let (all_targets, _) = testkit::graph_args(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Test,
            &parse("xqua test --all-targets"),
        )
        .unwrap();
        assert!(all_targets.doctests.is_empty());
        assert_eq!(units_of(&all_targets, "app", Target::Test(0)).len(), 1);

        let err = testkit::graph_args(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Test,
            &parse("xqua test --bin nope"),
        )
        .unwrap_err();
        assert_eq!(err.code, "build.target_not_found");
        let err = testkit::graph_args(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Test,
            &parse("xqua test --test nope"),
        )
        .unwrap_err();
        assert_eq!(err.code, "build.target_not_found");
    }

    #[test]
    fn test_clippy_graph_modes_and_build_scripts() {
        let mut kit = Kit::new("clippy-graph");
        kit.pkg(
            "app",
            true,
            "[dependencies]\nmember_dep = { path = \"../member_dep\" }\nreg_dep = { path = \"../reg_dep\" }\npm = { path = \"../pm\" }\n\
             [build-dependencies]\nbuild_member = { path = \"../build_member\" }\n",
            &[("src/lib.rs", ""), ("build.rs", "fn main() {}\n")],
        )
        .pkg(
            "member_dep",
            true,
            "",
            &[("src/lib.rs", ""), ("build.rs", "fn main() {}\n")],
        )
        .pkg("reg_dep", false, "", &[("src/lib.rs", "")])
        .pkg("pm", true, "[lib]\nproc-macro = true\n", &[("src/lib.rs", "")])
        .pkg(
            "build_member",
            true,
            "",
            &[("src/lib.rs", ""), ("build.rs", "fn main() {}\n")],
        );
        let load_with_reg = || {
            let mut pkgs = kit.load();
            let reg = testkit::find(&pkgs, "reg_dep");
            pkgs[reg].registry = Some(testkit::registry_pkg("reg_dep", &kit.root));
            pkgs
        };
        let parse = |text: &str| {
            let argv: Vec<String> = text.split_whitespace().map(str::to_string).collect();
            crate::parse_engine_argv(&argv).unwrap().unwrap()
        };

        // Without --no-deps: app and member_dep get Clippy + Clippy BuildScript;
        // reg_dep gets Check; pm (used as dep) gets Build; build_member (reached
        // solely as a build-dep) gets ONLY Build and NO Clippy BuildScript!
        let (g, _) = testkit::graph_args(
            load_with_reg(),
            &["app"],
            &Profiles::default(),
            ProfileName::Dev,
            &parse("xqua clippy -p app"),
        )
        .unwrap();
        let modes = |pkg: &str, target: Target| -> Vec<UnitMode> {
            let mut m: Vec<UnitMode> = units_of(&g, pkg, target)
                .into_iter()
                .map(|u| g.units[u].key.mode)
                .collect();
            m.sort();
            m
        };
        assert_eq!(modes("app", Target::Lib), [UnitMode::Clippy]);
        assert_eq!(
            modes("app", Target::BuildScript),
            [UnitMode::Build, UnitMode::Clippy]
        );
        assert_eq!(modes("member_dep", Target::Lib), [UnitMode::Clippy]);
        assert_eq!(
            modes("member_dep", Target::BuildScript),
            [UnitMode::Build, UnitMode::Clippy]
        );
        assert_eq!(modes("reg_dep", Target::Lib), [UnitMode::Check]);
        assert_eq!(modes("pm", Target::Lib), [UnitMode::Build]);
        assert_eq!(modes("build_member", Target::Lib), [UnitMode::Build]);
        assert_eq!(
            modes("build_member", Target::BuildScript),
            [UnitMode::Build],
            "workspace member reached solely as build-dep must not get Clippy BuildScript"
        );
        // Check that Target::Run still links to UnitMode::Build BuildScript.
        let app_run = units_of(&g, "app", Target::Run)[0];
        let compile = g.script_compile(app_run);
        assert_eq!(g.units[compile].key.mode, UnitMode::Build);
        // Check that Clippy BuildScript emits dep-info,metadata.
        let clippy_bs = units_of(&g, "app", Target::BuildScript)
            .into_iter()
            .find(|&u| g.units[u].key.mode == UnitMode::Clippy)
            .unwrap();
        assert_eq!(g.units[clippy_bs].emit, "dep-info,metadata");
        assert!(g.units[clippy_bs].root);

        // With --no-deps: member_dep gets Check (and NO Clippy BuildScript).
        let (g_nd, _) = testkit::graph_args(
            load_with_reg(),
            &["app"],
            &Profiles::default(),
            ProfileName::Dev,
            &parse("xqua clippy -p app --no-deps"),
        )
        .unwrap();
        let modes_nd = |pkg: &str, target: Target| -> Vec<UnitMode> {
            let mut m: Vec<UnitMode> = units_of(&g_nd, pkg, target)
                .into_iter()
                .map(|u| g_nd.units[u].key.mode)
                .collect();
            m.sort();
            m
        };
        assert_eq!(modes_nd("app", Target::Lib), [UnitMode::Clippy]);
        assert_eq!(modes_nd("member_dep", Target::Lib), [UnitMode::Check]);
        assert_eq!(
            modes_nd("member_dep", Target::BuildScript),
            [UnitMode::Build]
        );

        // UnitMode::Check and UnitMode::Clippy produce distinct metadata and extra.
        let (g_check, _) = testkit::graph_args(
            load_with_reg(),
            &["app"],
            &Profiles::default(),
            ProfileName::Dev,
            &parse("xqua check -p app"),
        )
        .unwrap();
        let check_lib = units_of(&g_check, "app", Target::Lib)[0];
        let clippy_lib = units_of(&g, "app", Target::Lib)[0];
        assert_ne!(
            g_check.units[check_lib].metadata,
            g.units[clippy_lib].metadata
        );
        assert_ne!(g_check.units[check_lib].extra, g.units[clippy_lib].extra);
        // Registry dep metadata matches identically between check and clippy!
        let check_reg = units_of(&g_check, "reg_dep", Target::Lib)[0];
        let clippy_reg = units_of(&g, "reg_dep", Target::Lib)[0];
        assert_eq!(
            g_check.units[check_reg].metadata,
            g.units[clippy_reg].metadata
        );
    }

    #[test]
    fn test_compile_kind_separation_and_no_collision_on_explicit_host() {
        let kit = kit("compile-kind");
        let parse = |text: &str| {
            let argv: Vec<String> = text.split_whitespace().map(str::to_string).collect();
            crate::parse_engine_argv(&argv).unwrap().unwrap()
        };

        // Explicit --target <HOST_TRIPLE> keeps host and target copies of `shared`
        // separate with distinct metadata (no engine.metadata_collision).
        let (host_explicit, _) = testkit::graph_args(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Dev,
            &parse(&format!(
                "xqua build --target {}",
                xqua_eco_rust::HOST_TRIPLE
            )),
        )
        .unwrap();
        let shared = units_of(&host_explicit, "shared", Target::Lib);
        assert_eq!(shared.len(), 2, "explicit target separates host and target");
        let mut kinds: Vec<CompileKind> = shared
            .iter()
            .map(|&u| host_explicit.units[u].key.kind)
            .collect();
        kinds.sort();
        assert_eq!(kinds, [CompileKind::Host, CompileKind::Target]);
        assert_ne!(
            host_explicit.units[shared[0]].metadata,
            host_explicit.units[shared[1]].metadata
        );

        // Cross target: build scripts compile for Host; app lib/bin compile for Target.
        let (wasm, _) = testkit::graph_args(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Dev,
            &parse("xqua build --target wasm32-unknown-unknown"),
        )
        .unwrap();
        let app_lib = units_of(&wasm, "app", Target::Lib)[0];
        let app_bs = units_of(&wasm, "app", Target::BuildScript)[0];
        let app_run = units_of(&wasm, "app", Target::Run)[0];
        assert_eq!(wasm.units[app_lib].key.kind, CompileKind::Target);
        assert_eq!(wasm.units[app_bs].key.kind, CompileKind::Host);
        assert_eq!(wasm.units[app_run].key.kind, CompileKind::Target);
    }

    #[test]
    fn test_cdylib_staticlib_emit_lto_and_dep_validation() {
        let mut kit = Kit::new("cdylib-staticlib");
        kit.pkg(
            "pure_cdylib",
            true,
            "[lib]\ncrate-type = [\"cdylib\"]\n[dependencies]\nhelper = { path = \"../helper\" }\n",
            &[("src/lib.rs", ""), ("src/main.rs", "fn main() {}\n")],
        )
        .pkg(
            "pure_static",
            true,
            "[lib]\ncrate-type = [\"staticlib\"]\n[dependencies]\nhelper = { path = \"../helper\" }\n",
            &[("src/lib.rs", "")],
        )
        .pkg(
            "mixed",
            true,
            "[lib]\ncrate-type = [\"cdylib\", \"rlib\"]\n[dependencies]\nhelper = { path = \"../helper\" }\n",
            &[("src/lib.rs", ""), ("src/main.rs", "fn main() {}\n")],
        )
        .pkg(
            "bad_consumer",
            true,
            "[dependencies]\npure_cdylib = { path = \"../pure_cdylib\" }\n",
            &[("src/lib.rs", "")],
        )
        .pkg("helper", false, "", &[("src/lib.rs", "")]);

        let mut lto_profiles = Profiles::default();
        lto_profiles.release.lto = Some(xqua_eco_rust::build_manifest::Lto::True);

        // Pure root cdylib + bin: lib emits dep-info,link, runs LTO, bin does NOT link own lib,
        // doctests skipped in Test mode.
        let (g, _) = testkit::graph(
            kit.load(),
            &["pure_cdylib"],
            &lto_profiles,
            ProfileName::Release,
            Mode::Build,
        )
        .unwrap();
        let lib = units_of(&g, "pure_cdylib", Target::Lib)[0];
        let bin = units_of(&g, "pure_cdylib", Target::Bin(0))[0];
        let helper = units_of(&g, "helper", Target::Lib)[0];
        assert!(!g.has_rlib(lib));
        assert!(g.has_cdylib(lib));
        assert!(!g.has_staticlib(lib));
        assert!(!g.is_pure_rlib(lib));
        assert_eq!(g.units[lib].emit, "dep-info,link");
        assert_eq!(g.units[lib].lto, Lto::Run(None));
        assert_eq!(g.units[helper].lto, Lto::OnlyBitcode);
        assert!(
            g.units[bin].deps.iter().all(|d| d.unit != lib),
            "bin must not link non-Rust-linkable own pure cdylib"
        );

        let (gt, _) = testkit::graph(
            kit.load(),
            &["pure_cdylib"],
            &Profiles::default(),
            ProfileName::Test,
            Mode::Test,
        )
        .unwrap();
        assert!(gt.doctests.is_empty(), "pure cdylib skips doctests");

        // Pure root staticlib with LTO: runs LTO and helper is OnlyBitcode.
        let (gs, _) = testkit::graph(
            kit.load(),
            &["pure_static"],
            &lto_profiles,
            ProfileName::Release,
            Mode::Build,
        )
        .unwrap();
        let slib = units_of(&gs, "pure_static", Target::Lib)[0];
        assert!(gs.has_staticlib(slib));
        assert!(!gs.has_rlib(slib));
        assert_eq!(gs.units[slib].emit, "dep-info,link");
        assert_eq!(gs.units[slib].lto, Lto::Run(None));

        // Mixed rlib+cdylib: succeeds without LTO and with LTO, emits dep-info,link
        // (never metadata), bin links own lib, and LTO uses ObjectAndBitcode.
        let (gm, _) = testkit::graph(
            kit.load(),
            &["mixed"],
            &Profiles::default(),
            ProfileName::Dev,
            Mode::Build,
        )
        .unwrap();
        let mlib = units_of(&gm, "mixed", Target::Lib)[0];
        let mbin = units_of(&gm, "mixed", Target::Bin(0))[0];
        assert!(gm.has_rlib(mlib));
        assert!(gm.has_cdylib(mlib));
        assert!(!gm.is_pure_rlib(mlib));
        assert_eq!(gm.units[mlib].emit, "dep-info,link");
        assert!(gm.units[mbin].deps.iter().any(|d| d.unit == mlib));

        let (gm_lto, _) = testkit::graph(
            kit.load(),
            &["mixed"],
            &lto_profiles,
            ProfileName::Release,
            Mode::Build,
        )
        .unwrap();
        let mlib_lto = units_of(&gm_lto, "mixed", Target::Lib)[0];
        assert_eq!(gm_lto.units[mlib_lto].lto, Lto::ObjectAndBitcode);
        assert_eq!(gm_lto.units[mlib_lto].emit, "dep-info,link");

        let mut thin_profiles = Profiles::default();
        thin_profiles.release.lto = Some(xqua_eco_rust::build_manifest::Lto::Thin);
        let (gm_thin, _) = testkit::graph(
            kit.load(),
            &["mixed"],
            &thin_profiles,
            ProfileName::Release,
            Mode::Build,
        )
        .unwrap();
        let mlib_thin = units_of(&gm_thin, "mixed", Target::Lib)[0];
        assert_eq!(gm_thin.units[mlib_thin].lto, Lto::ObjectAndBitcode);

        // Workspace selecting both pure_cdylib and bad_consumer refuses conformance.target_kind.
        let err = testkit::graph(
            kit.load(),
            &["pure_cdylib", "bad_consumer"],
            &Profiles::default(),
            ProfileName::Dev,
            Mode::Check,
        )
        .unwrap_err();
        assert_eq!(err.code, "conformance.target_kind");
    }

    #[test]
    fn test_affected_filter_prunes_unaffected_units_and_keeps_validation() {
        let mut kit = Kit::new("affected-filter");
        kit.pkg(
            "a",
            true,
            "",
            &[
                ("src/lib.rs", ""),
                ("src/main.rs", "fn main() {}\n"),
                ("tests/it_a.rs", ""),
            ],
        )
        .pkg("b", true, "", &[("src/lib.rs", ""), ("tests/it_b.rs", "")]);

        let parse = |text: &str| {
            let argv: Vec<String> = text.split_whitespace().map(str::to_string).collect();
            crate::parse_engine_argv(&argv).unwrap().unwrap()
        };

        // Only (a, Lib) affected: zero units for package `b`, zero doctests, zero bin/test for `a`.
        let mut args = parse("xqua test --workspace");
        let mut targets = BTreeSet::new();
        targets.insert(AffectedTarget {
            package: "a".to_string(),
            kind: AffectedTargetKind::Lib,
            name: "a".to_string(),
        });
        args.affected_filter = Some(crate::AffectedFilter::Test(targets));
        let (g, _) = testkit::graph_args(
            kit.load(),
            &["a", "b"],
            &Profiles::default(),
            ProfileName::Test,
            &args,
        )
        .unwrap();
        assert_eq!(units_of(&g, "a", Target::LibTest).len(), 1);
        assert!(units_of(&g, "a", Target::Lib).is_empty());
        assert!(units_of(&g, "a", Target::Bin(0)).is_empty());
        assert!(units_of(&g, "a", Target::Test(0)).is_empty());
        assert!(units_of(&g, "b", Target::Lib).is_empty());
        assert!(units_of(&g, "b", Target::LibTest).is_empty());
        assert!(g.doctests.is_empty());
        assert_eq!(
            g.selected_test_targets(),
            vec![AffectedTarget {
                package: "a".to_string(),
                kind: AffectedTargetKind::Lib,
                name: "a".to_string(),
            }]
        );

        // Empty filter still fails on nonexistent --test target.
        let mut bad = parse("xqua test --workspace --test nonexistent");
        bad.affected_filter = Some(crate::AffectedFilter::Test(BTreeSet::new()));
        let err = testkit::graph_args(
            kit.load(),
            &["a", "b"],
            &Profiles::default(),
            ProfileName::Test,
            &bad,
        )
        .unwrap_err();
        assert_eq!(err.code, "build.target_not_found");

        // Empty filter with valid selectors yields empty graph (0 units).
        let mut empty = parse("xqua test --workspace");
        empty.affected_filter = Some(crate::AffectedFilter::Test(BTreeSet::new()));
        let (g_empty, _) = testkit::graph_args(
            kit.load(),
            &["a", "b"],
            &Profiles::default(),
            ProfileName::Test,
            &empty,
        )
        .unwrap();
        assert!(g_empty.is_empty());
        assert!(g_empty.doctests.is_empty());
        assert!(g_empty.selected_test_targets().is_empty());
    }

    #[test]
    fn test_affected_check_filter_pre_interning_and_clippy_scripts() {
        let mut kit = Kit::new("affected-check-filter");
        kit.pkg(
            "a",
            true,
            "",
            &[
                ("src/lib.rs", ""),
                ("src/main.rs", "fn main() {}\n"),
                ("tests/it_a.rs", ""),
                ("build.rs", "fn main() {}\n"),
            ],
        )
        .pkg(
            "b",
            true,
            "[lib]\ntest = false\n[[bin]]\nname = \"b_cli\"\npath = \"src/main.rs\"\ntest = false\n",
            &[
                ("src/lib.rs", ""),
                ("src/main.rs", "fn main() {}\n"),
                ("build.rs", "fn main() {}\n"),
            ],
        )
        .pkg(
            "c",
            true,
            "",
            &[("src/lib.rs", ""), ("build.rs", "fn main() {}\n")],
        );

        let parse = |text: &str| {
            let argv: Vec<String> = text.split_whitespace().map(str::to_string).collect();
            crate::parse_engine_argv(&argv).unwrap().unwrap()
        };

        let mut check_targets = BTreeSet::new();
        check_targets.insert(AffectedCheckTarget {
            package: "a".to_string(),
            kind: CheckTargetKind::Lib,
            name: "a".to_string(),
        });
        check_targets.insert(AffectedCheckTarget {
            package: "b".to_string(),
            kind: CheckTargetKind::Lib,
            name: "b".to_string(),
        });

        // Mode::Check includes `test = false` lib `b`, skips `a` bin/test and all of `c`.
        let mut check_args = parse("xqua check --workspace");
        check_args.affected_filter = Some(AffectedFilter::Check(check_targets.clone()));
        let (g_check, _) = testkit::graph_args(
            kit.load(),
            &["a", "b", "c"],
            &Profiles::default(),
            ProfileName::Dev,
            &check_args,
        )
        .unwrap();
        assert_eq!(units_of(&g_check, "a", Target::Lib).len(), 1);
        assert!(units_of(&g_check, "a", Target::Bin(0)).is_empty());
        assert!(units_of(&g_check, "a", Target::LibTest).is_empty());
        assert!(units_of(&g_check, "a", Target::Test(0)).is_empty());
        assert_eq!(units_of(&g_check, "b", Target::Lib).len(), 1);
        assert!(units_of(&g_check, "b", Target::Bin(0)).is_empty());
        assert!(units_of(&g_check, "c", Target::Lib).is_empty());
        assert!(units_of(&g_check, "c", Target::BuildScript).is_empty());
        assert!(units_of(&g_check, "c", Target::Run).is_empty());
        assert_eq!(
            g_check.selected_check_targets(),
            vec![
                AffectedCheckTarget {
                    package: "a".to_string(),
                    kind: CheckTargetKind::Lib,
                    name: "a".to_string(),
                },
                AffectedCheckTarget {
                    package: "b".to_string(),
                    kind: CheckTargetKind::Lib,
                    name: "b".to_string(),
                },
            ]
        );

        // Mode::Clippy with only `a` Lib affected prunes `b` and `c` completely,
        // including their clippy BuildScript units.
        let mut only_a = BTreeSet::new();
        only_a.insert(AffectedCheckTarget {
            package: "a".to_string(),
            kind: CheckTargetKind::Lib,
            name: "a".to_string(),
        });
        let mut clippy_args = parse("xqua clippy --workspace");
        clippy_args.affected_filter = Some(AffectedFilter::Check(only_a));
        let (g_clippy, _) = testkit::graph_args(
            kit.load(),
            &["a", "b", "c"],
            &Profiles::default(),
            ProfileName::Dev,
            &clippy_args,
        )
        .unwrap();
        assert_eq!(units_of(&g_clippy, "a", Target::Lib).len(), 1);
        assert!(
            units_of(&g_clippy, "a", Target::BuildScript)
                .iter()
                .any(|&u| g_clippy.units[u].key.mode == UnitMode::Clippy)
        );
        assert!(units_of(&g_clippy, "b", Target::Lib).is_empty());
        assert!(units_of(&g_clippy, "b", Target::BuildScript).is_empty());
        assert!(units_of(&g_clippy, "c", Target::Lib).is_empty());
        assert!(units_of(&g_clippy, "c", Target::BuildScript).is_empty());
    }

    #[test]
    fn test_affected_check_filter_libtest_only_selectors_and_invariants() {
        let mut kit = Kit::new("affected-check-libtest");
        kit.pkg(
            "a",
            true,
            "",
            &[
                ("src/lib.rs", ""),
                ("src/main.rs", "fn main() {}\n"),
                ("tests/it_a.rs", ""),
                ("build.rs", "fn main() {}\n"),
            ],
        );

        let parse = |text: &str| {
            let argv: Vec<String> = text.split_whitespace().map(str::to_string).collect();
            crate::parse_engine_argv(&argv).unwrap().unwrap()
        };

        let mut lib_test_only = BTreeSet::new();
        lib_test_only.insert(AffectedCheckTarget {
            package: "a".to_string(),
            kind: CheckTargetKind::LibTest,
            name: "a".to_string(),
        });

        // Default check/clippy without --tests or --all-targets skips LibTest-only edits cleanly.
        for cmd in [
            "xqua check --workspace",
            "xqua clippy --workspace",
            "xqua check --lib",
        ] {
            let mut args = parse(cmd);
            args.affected_filter = Some(AffectedFilter::Check(lib_test_only.clone()));
            let (g, _) = testkit::graph_args(
                kit.load(),
                &["a"],
                &Profiles::default(),
                ProfileName::Dev,
                &args,
            )
            .unwrap();
            assert!(g.is_empty(), "{cmd} must stay empty for LibTest-only");
            assert!(g.selected_check_targets().is_empty(), "{cmd}");
        }

        // With --tests or --all-targets, ONLY Target::LibTest is interned.
        for cmd in [
            "xqua check --workspace --tests",
            "xqua clippy --workspace --tests",
            "xqua check --workspace --all-targets",
        ] {
            let mut args = parse(cmd);
            args.affected_filter = Some(AffectedFilter::Check(lib_test_only.clone()));
            let (g, _) = testkit::graph_args(
                kit.load(),
                &["a"],
                &Profiles::default(),
                ProfileName::Dev,
                &args,
            )
            .unwrap();
            assert_eq!(units_of(&g, "a", Target::LibTest).len(), 1, "{cmd}");
            assert!(units_of(&g, "a", Target::Lib).is_empty(), "{cmd}");
            assert!(units_of(&g, "a", Target::Bin(0)).is_empty(), "{cmd}");
            assert!(units_of(&g, "a", Target::BinTest(0)).is_empty(), "{cmd}");
            assert!(units_of(&g, "a", Target::Test(0)).is_empty(), "{cmd}");
            assert_eq!(
                g.selected_check_targets(),
                vec![AffectedCheckTarget {
                    package: "a".to_string(),
                    kind: CheckTargetKind::LibTest,
                    name: "a".to_string(),
                }],
                "{cmd}"
            );
        }

        // Bin, BinTest, Test gating under --all-targets.
        let mut mixed = BTreeSet::new();
        mixed.insert(AffectedCheckTarget {
            package: "a".to_string(),
            kind: CheckTargetKind::BinTest,
            name: "a".to_string(),
        });
        mixed.insert(AffectedCheckTarget {
            package: "a".to_string(),
            kind: CheckTargetKind::Test,
            name: "it_a".to_string(),
        });
        let mut all_targets_args = parse("xqua check --workspace --all-targets");
        all_targets_args.affected_filter = Some(AffectedFilter::Check(mixed));
        let (g_mixed, _) = testkit::graph_args(
            kit.load(),
            &["a"],
            &Profiles::default(),
            ProfileName::Dev,
            &all_targets_args,
        )
        .unwrap();
        assert_eq!(units_of(&g_mixed, "a", Target::BinTest(0)).len(), 1);
        assert_eq!(units_of(&g_mixed, "a", Target::Test(0)).len(), 1);
        assert!(units_of(&g_mixed, "a", Target::Bin(0)).is_empty());
        assert!(units_of(&g_mixed, "a", Target::LibTest).is_empty());
        assert_eq!(
            g_mixed.selected_check_targets(),
            vec![
                AffectedCheckTarget {
                    package: "a".to_string(),
                    kind: CheckTargetKind::BinTest,
                    name: "a".to_string(),
                },
                AffectedCheckTarget {
                    package: "a".to_string(),
                    kind: CheckTargetKind::Test,
                    name: "it_a".to_string(),
                },
            ]
        );

        // R10: empty Check filter still validates --bin / --test targets.
        let mut bad = parse("xqua check --workspace --bin missing");
        bad.affected_filter = Some(AffectedFilter::Check(BTreeSet::new()));
        let err = testkit::graph_args(
            kit.load(),
            &["a"],
            &Profiles::default(),
            ProfileName::Dev,
            &bad,
        )
        .unwrap_err();
        assert_eq!(err.code, "build.target_not_found");

        // Defensive invariant guards: Mode::Build rejects any filter; mismatched variants fail.
        let mut build_args = parse("xqua build --workspace");
        build_args.affected_filter = Some(AffectedFilter::Check(BTreeSet::new()));
        let err = testkit::graph_args(
            kit.load(),
            &["a"],
            &Profiles::default(),
            ProfileName::Dev,
            &build_args,
        )
        .unwrap_err();
        assert_eq!(err.code, "engine.affected_build_forbidden");
        assert_eq!(err.exit, 4);

        let mut check_with_test = parse("xqua check --workspace");
        check_with_test.affected_filter = Some(AffectedFilter::Test(BTreeSet::new()));
        let err = testkit::graph_args(
            kit.load(),
            &["a"],
            &Profiles::default(),
            ProfileName::Dev,
            &check_with_test,
        )
        .unwrap_err();
        assert_eq!(err.code, "engine.affected_filter_mismatch");
        assert_eq!(err.exit, 4);

        let mut test_with_check = parse("xqua test --workspace");
        test_with_check.affected_filter = Some(AffectedFilter::Check(BTreeSet::new()));
        let err = testkit::graph_args(
            kit.load(),
            &["a"],
            &Profiles::default(),
            ProfileName::Test,
            &test_with_check,
        )
        .unwrap_err();
        assert_eq!(err.code, "engine.affected_filter_mismatch");
        assert_eq!(err.exit, 4);
    }

    #[test]
    fn test_share_splits_identical_unitkey_on_divergent_dep_features() {
        let mut kit = Kit::new("share-divergent-dep-features");
        kit.pkg(
            "app",
            true,
            "[dependencies]\n\
             mid = { path = \"../mid\" }\n\
             leaf = { path = \"../leaf\", features = [\"extra\"] }\n\
             pm = { path = \"../pm\" }\n",
            &[("src/lib.rs", "")],
        )
        .pkg(
            "pm",
            true,
            "[lib]\nproc-macro = true\n\
             [dependencies]\n\
             mid = { path = \"../mid\" }\n\
             leaf = { path = \"../leaf\" }\n",
            &[("src/lib.rs", "")],
        )
        .pkg(
            "mid",
            false,
            "[dependencies]\nleaf = { path = \"../leaf\" }\n",
            &[("src/lib.rs", "")],
        )
        .pkg(
            "leaf",
            false,
            "[features]\nextra = []\n",
            &[("src/lib.rs", "")],
        );

        let (graph, _) = testkit::graph(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Dev,
            Mode::Build,
        )
        .unwrap();

        let mids = units_of(&graph, "mid", Target::Lib);
        assert_eq!(mids.len(), 2, "mid must split on divergent leaf features");
        let normal_mid = mids
            .iter()
            .copied()
            .find(|&u| !graph.units[u].host_only)
            .expect("normal mid");
        let host_mid = mids
            .iter()
            .copied()
            .find(|&u| graph.units[u].host_only)
            .expect("host mid");
        assert_ne!(normal_mid, host_mid);
        assert_ne!(
            graph.units[normal_mid].metadata,
            graph.units[host_mid].metadata
        );
        assert_ne!(graph.units[normal_mid].extra, graph.units[host_mid].extra);
        assert_eq!(graph.units[normal_mid].key.profile.debuginfo, "2");
        assert_eq!(graph.units[host_mid].key.profile.debuginfo, "0");

        let mut normalized_host_key = graph.units[host_mid].key.clone();
        normalized_host_key.profile.debuginfo = "2".to_string();
        assert_eq!(graph.units[normal_mid].key, normalized_host_key);

        let normal_leaf = graph.units[normal_mid]
            .deps
            .iter()
            .find(|d| graph.pkg(d.unit).manifest.name == "leaf")
            .expect("normal mid leaf dep")
            .unit;
        let host_leaf = graph.units[host_mid]
            .deps
            .iter()
            .find(|d| graph.pkg(d.unit).manifest.name == "leaf")
            .expect("host mid leaf dep")
            .unit;
        assert_ne!(normal_leaf, host_leaf);
        assert_eq!(graph.units[normal_leaf].key.features, ["extra"]);
        assert!(graph.units[host_leaf].key.features.is_empty());

        let pm = units_of(&graph, "pm", Target::Lib)[0];
        assert!(graph.units[pm].deps.iter().any(|d| d.unit == host_mid));
        assert!(graph.units[pm].deps.iter().any(|d| d.unit == host_leaf));
    }

    #[test]
    fn test_share_splits_multihop_and_explicit_debuginfo() {
        let mut kit = Kit::new("share-multihop-split");
        kit.pkg(
            "app",
            true,
            "[dependencies]\n\
             top = { path = \"../top\" }\n\
             leaf = { path = \"../leaf\", features = [\"extra\"] }\n\
             common = { path = \"../common\" }\n\
             pm = { path = \"../pm\" }\n",
            &[("src/lib.rs", "")],
        )
        .pkg(
            "pm",
            true,
            "[lib]\nproc-macro = true\n\
             [dependencies]\n\
             top = { path = \"../top\" }\n\
             common = { path = \"../common\" }\n",
            &[("src/lib.rs", "")],
        )
        .pkg(
            "top",
            false,
            "[dependencies]\n\
             mid = { path = \"../mid\" }\n\
             common = { path = \"../common\" }\n",
            &[("src/lib.rs", "")],
        )
        .pkg(
            "mid",
            false,
            "[dependencies]\nleaf = { path = \"../leaf\" }\n",
            &[("src/lib.rs", "")],
        )
        .pkg(
            "leaf",
            false,
            "[features]\nextra = []\n",
            &[("src/lib.rs", "")],
        )
        .pkg("common", false, "", &[("src/lib.rs", "")]);

        let (graph, _) = testkit::graph(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Dev,
            Mode::Build,
        )
        .unwrap();

        let commons = units_of(&graph, "common", Target::Lib);
        assert_eq!(commons.len(), 1, "identical-closure common merges");
        assert!(!graph.units[commons[0]].host_only);
        assert_eq!(graph.units[commons[0]].key.profile.debuginfo, "2");

        let mids = units_of(&graph, "mid", Target::Lib);
        assert_eq!(mids.len(), 2, "mid splits at height 1");
        let normal_mid = mids
            .iter()
            .copied()
            .find(|&u| !graph.units[u].host_only)
            .unwrap();
        let host_mid = mids
            .iter()
            .copied()
            .find(|&u| graph.units[u].host_only)
            .unwrap();
        assert_eq!(graph.units[normal_mid].key.profile.debuginfo, "2");
        assert_eq!(graph.units[host_mid].key.profile.debuginfo, "0");

        let tops = units_of(&graph, "top", Target::Lib);
        assert_eq!(
            tops.len(),
            2,
            "top splits at height 2 without accidental re-merge"
        );
        let normal_top = tops
            .iter()
            .copied()
            .find(|&u| !graph.units[u].host_only)
            .unwrap();
        let host_top = tops
            .iter()
            .copied()
            .find(|&u| graph.units[u].host_only)
            .unwrap();
        assert_ne!(
            graph.units[normal_top].metadata,
            graph.units[host_top].metadata
        );
        assert_eq!(graph.units[normal_top].key.profile.debuginfo, "2");
        assert_eq!(graph.units[host_top].key.profile.debuginfo, "0");
        assert!(
            graph.units[normal_top]
                .deps
                .iter()
                .any(|d| d.unit == normal_mid)
        );
        assert!(
            graph.units[normal_top]
                .deps
                .iter()
                .any(|d| d.unit == commons[0])
        );
        assert!(
            graph.units[host_top]
                .deps
                .iter()
                .any(|d| d.unit == host_mid)
        );
        assert!(
            graph.units[host_top]
                .deps
                .iter()
                .any(|d| d.unit == commons[0])
        );

        // When the full ShareKey matches across hops, explicit debuginfo is adopted everywhere.
        let mut matched_kit = Kit::new("share-multihop-matched");
        matched_kit
            .pkg(
                "app",
                true,
                "[dependencies]\n\
                 top = { path = \"../top\" }\n\
                 common = { path = \"../common\" }\n\
                 pm = { path = \"../pm\" }\n",
                &[("src/lib.rs", "")],
            )
            .pkg(
                "pm",
                true,
                "[lib]\nproc-macro = true\n\
                 [dependencies]\n\
                 top = { path = \"../top\" }\n\
                 common = { path = \"../common\" }\n",
                &[("src/lib.rs", "")],
            )
            .pkg(
                "top",
                false,
                "[dependencies]\n\
                 mid = { path = \"../mid\" }\n\
                 common = { path = \"../common\" }\n",
                &[("src/lib.rs", "")],
            )
            .pkg(
                "mid",
                false,
                "[dependencies]\nleaf = { path = \"../leaf\" }\n",
                &[("src/lib.rs", "")],
            )
            .pkg(
                "leaf",
                false,
                "[features]\nextra = []\n",
                &[("src/lib.rs", "")],
            )
            .pkg("common", false, "", &[("src/lib.rs", "")]);

        let (matched, _) = testkit::graph(
            matched_kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Dev,
            Mode::Build,
        )
        .unwrap();
        for name in ["leaf", "mid", "top", "common"] {
            let units = units_of(&matched, name, Target::Lib);
            assert_eq!(units.len(), 1, "{name} merges when full closure matches");
            assert!(!matched.units[units[0]].host_only);
            assert_eq!(matched.units[units[0]].key.profile.debuginfo, "2");
        }
    }

    #[test]
    fn test_share_splits_run_unit_on_divergent_links_dep() {
        let mut kit = Kit::new("share-run-links-split");
        kit.pkg(
            "app",
            true,
            "[dependencies]\n\
             bridge = { path = \"../bridge\" }\n\
             sys = { path = \"../sys\", features = [\"extra\"] }\n\
             pm = { path = \"../pm\" }\n",
            &[("src/lib.rs", "")],
        )
        .pkg(
            "pm",
            true,
            "[lib]\nproc-macro = true\n\
             [dependencies]\n\
             bridge = { path = \"../bridge\" }\n",
            &[("src/lib.rs", "")],
        )
        .pkg(
            "bridge",
            false,
            "[dependencies]\nsys = { path = \"../sys\" }\n",
            &[("src/lib.rs", ""), ("build.rs", "fn main() {}\n")],
        )
        .pkg(
            "sys",
            false,
            "links = \"sys\"\n[features]\nextra = []\n",
            &[("src/lib.rs", ""), ("build.rs", "fn main() {}\n")],
        );

        let (graph, _) = testkit::graph(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Dev,
            Mode::Build,
        )
        .unwrap();

        let bridge_runs = units_of(&graph, "bridge", Target::Run);
        assert_eq!(
            bridge_runs.len(),
            2,
            "Target::Run must split when links dependency Run unit diverges"
        );
        let normal_run = bridge_runs
            .iter()
            .copied()
            .find(|&u| !graph.units[u].host_only)
            .expect("normal bridge run");
        let host_run = bridge_runs
            .iter()
            .copied()
            .find(|&u| graph.units[u].host_only)
            .expect("host bridge run");
        assert_ne!(
            graph.units[normal_run].metadata,
            graph.units[host_run].metadata
        );

        let sys_dep = |run: usize| {
            graph.units[run]
                .deps
                .iter()
                .find(|d| {
                    graph.pkg(d.unit).manifest.name == "sys"
                        && graph.units[d.unit].key.target == Target::Run
                })
                .expect("links sys Run dep")
                .unit
        };
        let normal_sys_run = sys_dep(normal_run);
        let host_sys_run = sys_dep(host_run);
        assert_ne!(normal_sys_run, host_sys_run);
        assert_eq!(graph.units[normal_sys_run].key.features, ["extra"]);
        assert!(graph.units[host_sys_run].key.features.is_empty());
    }

    #[test]
    fn test_share_rejects_pre_unit_cycle() {
        let profile = profile::resolve(&Profiles::default(), &ProfileName::Dev, "a", true, false);
        let make_key = |pkg: usize| UnitKey {
            pkg,
            target: Target::Lib,
            kind: CompileKind::Host,
            mode: UnitMode::Build,
            profile: profile.clone(),
            features: Vec::new(),
            crate_type_override: None,
            extra_rustc_args: Vec::new(),
        };
        let cyclic = vec![
            PreUnit {
                key: make_key(0),
                for_host: false,
                deps: vec![UnitDep {
                    unit: 1,
                    extern_name: None,
                }],
            },
            PreUnit {
                key: make_key(1),
                for_host: false,
                deps: vec![UnitDep {
                    unit: 0,
                    extern_name: None,
                }],
            },
        ];
        let err = pre_heights(&cyclic).unwrap_err();
        assert_eq!(err.code, "engine.unit_cycle");
        assert_eq!(err.exit, 4);

        let out_of_range = vec![PreUnit {
            key: make_key(0),
            for_host: false,
            deps: vec![UnitDep {
                unit: 99,
                extern_name: None,
            }],
        }];
        let err = pre_heights(&out_of_range).unwrap_err();
        assert_eq!(err.code, "engine.unit_cycle");
        assert_eq!(err.exit, 4);

        let err = resolve_id(&[Some(0)], 5).unwrap_err();
        assert_eq!(err.code, "engine.unit_cycle");
        assert_eq!(err.exit, 4);
    }

    #[test]
    fn test_rustc_mode_single_target_override_and_metadata() {
        let mut kit = Kit::new("rustc-mode");
        kit.pkg(
            "mix",
            true,
            "[lib]\ncrate-type = [\"cdylib\", \"rlib\"]\n[dependencies]\ndep = { path = \"../dep\" }\n",
            &[("src/lib.rs", ""), ("src/main.rs", "fn main() {}\n")],
        )
        .pkg("dep", false, "", &[("src/lib.rs", "")])
        .pkg(
            "pm",
            true,
            "[lib]\nproc-macro = true\n",
            &[("src/lib.rs", "")],
        )
        .pkg("empty", true, "", &[]);

        let parse = |text: &str| {
            let argv: Vec<String> = text.split_whitespace().map(str::to_string).collect();
            crate::parse_engine_argv(&argv).unwrap().unwrap()
        };

        // 0 targets -> build.target_not_found.
        let err = testkit::graph_args(
            kit.load(),
            &["empty"],
            &Profiles::default(),
            ProfileName::Dev,
            &parse("xqua rustc --bin missing"),
        );
        // `--bin missing` already caught at bin check, while `--bins` on lib-only `empty` hits 0 candidates.
        assert_eq!(err.unwrap_err().code, "build.target_not_found");
        let err = testkit::graph_args(
            kit.load(),
            &["empty"],
            &Profiles::default(),
            ProfileName::Dev,
            &parse("xqua rustc --bins"),
        )
        .unwrap_err();
        assert_eq!(err.code, "build.target_not_found");

        // > 1 targets -> conformance.rustc_multiple_targets.
        let err = testkit::graph_args(
            kit.load(),
            &["mix"],
            &Profiles::default(),
            ProfileName::Dev,
            &parse("xqua rustc"),
        )
        .unwrap_err();
        assert_eq!(err.code, "conformance.rustc_multiple_targets");

        // --crate-type on bin -> conformance.rustc_crate_type_target.
        let err = testkit::graph_args(
            kit.load(),
            &["mix"],
            &Profiles::default(),
            ProfileName::Dev,
            &parse("xqua rustc --bin mix --crate-type staticlib"),
        )
        .unwrap_err();
        assert_eq!(err.code, "conformance.rustc_crate_type_target");

        // --crate-type on proc-macro or requesting proc-macro/bin -> conformance.target_kind.
        let err = testkit::graph_args(
            kit.load(),
            &["pm"],
            &Profiles::default(),
            ProfileName::Dev,
            &parse("xqua rustc --lib --crate-type staticlib"),
        )
        .unwrap_err();
        assert_eq!(err.code, "conformance.target_kind");
        let err = testkit::graph_args(
            kit.load(),
            &["mix"],
            &Profiles::default(),
            ProfileName::Dev,
            &parse("xqua rustc --lib --crate-type bin"),
        )
        .unwrap_err();
        assert_eq!(err.code, "conformance.target_kind");

        // Single lib root with --crate-type staticlib + lto=fat + extra args:
        // root runs LTO fat, dep is OnlyBitcode and matches xqua build metadata.
        let mut fat = Profiles::default();
        fat.release.lto = Some(xqua_eco_rust::build_manifest::Lto::Fat);
        let (build_g, _) = testkit::graph_args(
            kit.load(),
            &["mix"],
            &fat,
            ProfileName::Release,
            &parse("xqua build --release --lib"),
        )
        .unwrap();
        let (rustc_g, _) = testkit::graph_args(
            kit.load(),
            &["mix"],
            &fat,
            ProfileName::Release,
            &parse("xqua rustc --release --lib --crate-type staticlib -- --cfg custom_flag"),
        )
        .unwrap();

        let r_lib = units_of(&rustc_g, "mix", Target::Lib)[0];
        let r_dep = units_of(&rustc_g, "dep", Target::Lib)[0];
        let b_lib = units_of(&build_g, "mix", Target::Lib)[0];
        let b_dep = units_of(&build_g, "dep", Target::Lib)[0];

        assert_eq!(rustc_g.effective_crate_types(r_lib), ["staticlib"]);
        assert_eq!(rustc_g.units[r_lib].emit, "dep-info,link");
        assert_eq!(rustc_g.units[r_lib].lto, Lto::Run(Some("fat")));
        assert_eq!(rustc_g.units[r_dep].lto, Lto::OnlyBitcode);
        assert!(rustc_g.units[r_dep].key.crate_type_override.is_none());
        assert!(rustc_g.units[r_dep].key.extra_rustc_args.is_empty());
        assert_eq!(
            rustc_g.units[r_dep].metadata, build_g.units[b_dep].metadata,
            "dependency metadata must match xqua build for 100% cache reuse"
        );
        assert_ne!(
            rustc_g.units[r_lib].metadata, build_g.units[b_lib].metadata,
            "root metadata must differ when crate_type_override/extra_rustc_args are set"
        );
    }

    #[test]
    fn test_filter_prune_skips_pruned_test_targets() {
        let mut kit = Kit::new("filter-prune-graph");
        kit.pkg(
            "app",
            true,
            "[[test]]\nname = \"it_a\"\npath = \"tests/it_a.rs\"\n\
             [[test]]\nname = \"it_b\"\npath = \"tests/it_b.rs\"\n",
            &[
                ("src/lib.rs", ""),
                ("src/main.rs", "fn main() {}\n"),
                ("tests/it_a.rs", ""),
                ("tests/it_b.rs", ""),
            ],
        );
        let mut args = crate::parse_engine_argv(&[
            "xqua".into(),
            "test".into(),
            "-p".into(),
            "app".into(),
            "--".into(),
            "only_b".into(),
        ])
        .unwrap()
        .unwrap();
        let mut pruned = BTreeSet::new();
        pruned.insert(AffectedTarget {
            package: "app".into(),
            kind: AffectedTargetKind::Lib,
            name: "app".into(),
        });
        pruned.insert(AffectedTarget {
            package: "app".into(),
            kind: AffectedTargetKind::Bin,
            name: "app".into(),
        });
        pruned.insert(AffectedTarget {
            package: "app".into(),
            kind: AffectedTargetKind::Test,
            name: "it_a".into(),
        });
        args.set_filter_prune(pruned, BTreeSet::new());

        let (g, _) = testkit::graph_args(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Test,
            &args,
        )
        .unwrap();
        assert!(units_of(&g, "app", Target::LibTest).is_empty());
        assert!(units_of(&g, "app", Target::BinTest(0)).is_empty());
        assert!(units_of(&g, "app", Target::Test(0)).is_empty());
        assert_eq!(units_of(&g, "app", Target::Test(1)).len(), 1);
        assert_eq!(
            g.pruned_suite_ids,
            vec!["app::lib", "app::bin:app", "app::test:it_a"]
        );
    }
}
