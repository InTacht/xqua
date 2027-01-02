//! Per-unit invocations in cargo 1.97.1's order: the rustc argv, cwd, and
//! environment of a compile unit, and the environment of a build-script run.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use xqua_bridge::Purpose;
use xqua_build::IN_ACTION_ENV;
use xqua_eco_rust::{HOST_TRIPLE, cfg::Cfg};
use xqua_home::TestEnvIsolation;

use crate::{
    graph::{CompileKind, DoctestPlan, Lto, Target, UnitGraph, UnitMode},
    lints::lint_flags,
    plan::EnginePlan,
    script::{Directives, LinkArgTarget, cfg_env, envify, is_artifact_path, search_path},
    test_access::OwnHome,
};

/// Output artifact kind for target-specific filename formatting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ArtifactKind {
    Bin,
    Cdylib,
    ProcMacro,
    Staticlib,
}

/// Environment variable controlling dynamic library search paths on the host.
pub(crate) fn dylib_path_envvar() -> &'static str {
    if cfg!(target_os = "macos") {
        "DYLD_FALLBACK_LIBRARY_PATH"
    } else if cfg!(windows) {
        "PATH"
    } else {
        "LD_LIBRARY_PATH"
    }
}

/// Path list separator for [`dylib_path_envvar`] on the host.
pub(crate) fn dylib_path_sep() -> &'static str {
    if cfg!(windows) { ";" } else { ":" }
}

/// Target naming facts derived from `rustc --print=cfg`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TargetNaming {
    pub(crate) arch: String,
    pub(crate) os: String,
    pub(crate) env: String,
}

impl TargetNaming {
    pub(crate) fn from_cfgs(cfgs: &[Cfg]) -> Self {
        let mut arch = String::new();
        let mut os = String::new();
        let mut env = String::new();
        for cfg in cfgs {
            if let Cfg::KeyPair(key, value) = cfg {
                match key.as_str() {
                    "target_arch" => arch = value.clone(),
                    "target_os" => os = value.clone(),
                    "target_env" => env = value.clone(),
                    _ => {}
                }
            }
        }
        TargetNaming { arch, os, env }
    }
}

/// Target-specific output filename for a `cdylib`, `staticlib`, or `bin`/test.
pub(crate) fn target_artifact_name(
    naming: &TargetNaming,
    kind: ArtifactKind,
    base: &str,
) -> String {
    let is_wasm = matches!(naming.arch.as_str(), "wasm32" | "wasm64");
    let is_windows = naming.os == "windows";
    let is_apple = matches!(
        naming.os.as_str(),
        "macos" | "ios" | "tvos" | "watchos" | "visionos"
    );
    match kind {
        ArtifactKind::Cdylib => {
            if is_wasm {
                format!("{base}.wasm")
            } else if is_windows {
                format!("{base}.dll")
            } else if is_apple {
                format!("lib{base}.dylib")
            } else {
                format!("lib{base}.so")
            }
        }
        ArtifactKind::ProcMacro => {
            if is_windows {
                format!("{base}.dll")
            } else if is_apple {
                format!("lib{base}.dylib")
            } else {
                format!("lib{base}.so")
            }
        }
        ArtifactKind::Staticlib => {
            if is_windows && naming.env == "msvc" {
                format!("{base}.lib")
            } else {
                format!("lib{base}.a")
            }
        }
        ArtifactKind::Bin => {
            if is_wasm {
                format!("{base}.wasm")
            } else if is_windows {
                format!("{base}.exe")
            } else {
                base.to_string()
            }
        }
    }
}

/// Fixed paths of one run, split between host and target when `--target` is set.
#[derive(Clone, Debug)]
pub(crate) struct Layout {
    pub(crate) engine_dir: PathBuf,
    /// `<engine dir>/<profile-dir>`.
    pub(crate) host_profile_dir: PathBuf,
    pub(crate) host_deps: PathBuf,
    pub(crate) host_build: PathBuf,
    pub(crate) host_units: PathBuf,
    /// `<engine dir>/<target>/<profile-dir>` when `explicit_target`, else `host_profile_dir`.
    pub(crate) target_profile_dir: PathBuf,
    pub(crate) target_deps: PathBuf,
    pub(crate) target_build: PathBuf,
    pub(crate) target_units: PathBuf,
    pub(crate) host_naming: TargetNaming,
    pub(crate) target_naming: TargetNaming,
    pub(crate) jobserver_auth: String,
    /// `<home>/build/shared/r`: shared run roots, artifact paths like the
    /// engine dir.
    pub(crate) store_runs: PathBuf,
}

impl Layout {
    /// True when a `rustc-link-search` value names a build artifact: the
    /// engine dir or a shared run root.
    pub(crate) fn is_artifact(&self, value: &str) -> bool {
        is_artifact_path(value, &self.engine_dir)
            || (!self.store_runs.as_os_str().is_empty()
                && is_artifact_path(value, &self.store_runs))
    }

    /// The directories of the engine dir that hold only build artifacts.
    pub(crate) fn artifact_dirs(&self) -> BTreeSet<PathBuf> {
        [
            &self.host_deps,
            &self.host_build,
            &self.target_deps,
            &self.target_build,
        ]
        .into_iter()
        .cloned()
        .collect()
    }

    /// The `OUT_DIR`s in `run_out` that live in the shared store.
    pub(crate) fn shared_runs<'a>(
        &'a self,
        run_out: &'a [PathBuf],
    ) -> impl Iterator<Item = PathBuf> + 'a {
        run_out
            .iter()
            .filter(|out| {
                !self.store_runs.as_os_str().is_empty() && out.starts_with(&self.store_runs)
            })
            .cloned()
    }

    /// The real directory of an artifact search path that leads out of the
    /// engine dir and the shared run roots through a link.
    pub(crate) fn linked_out(&self, value: &str) -> Option<PathBuf> {
        let real = |path: &Path| {
            std::fs::canonicalize(path)
                .map(xqua_os::simplify_windows_verbatim)
                .ok()
        };
        let target = real(Path::new(search_path(value)))?;
        let inside = [&self.engine_dir, &self.store_runs]
            .into_iter()
            .filter(|root| !root.as_os_str().is_empty())
            .filter_map(|root| real(root))
            .any(|root| target.starts_with(root));
        (!inside).then_some(target)
    }

    pub(crate) fn new(plan: &EnginePlan) -> Self {
        let default_auth = if cfg!(windows) {
            format!("-j --jobserver-auth=xqua-js-{}-pending", plan.enginekey)
        } else {
            format!(
                "-j --jobserver-auth=fifo:{}",
                plan.engine_dir.join("jobserver.fifo").display()
            )
        };
        Layout::with_jobserver(plan, default_auth)
    }

    pub(crate) fn with_jobserver(plan: &EnginePlan, jobserver_auth: String) -> Self {
        let host_profile_dir = plan.engine_dir.join(plan.profile.dir());
        let target_profile_dir = if plan.explicit_target {
            plan.engine_dir.join(&plan.target).join(plan.profile.dir())
        } else {
            host_profile_dir.clone()
        };
        Layout {
            engine_dir: plan.engine_dir.clone(),
            host_deps: host_profile_dir.join("deps"),
            host_build: host_profile_dir.join("build"),
            host_units: host_profile_dir.join("units"),
            host_profile_dir,
            target_deps: target_profile_dir.join("deps"),
            target_build: target_profile_dir.join("build"),
            target_units: target_profile_dir.join("units"),
            target_profile_dir,
            host_naming: TargetNaming::from_cfgs(&plan.host_cfgs),
            target_naming: TargetNaming::from_cfgs(&plan.target_cfgs),
            jobserver_auth,
            store_runs: PathBuf::new(),
        }
    }

    pub(crate) fn deps_for(&self, kind: CompileKind) -> &Path {
        match kind {
            CompileKind::Host => &self.host_deps,
            CompileKind::Target => &self.target_deps,
        }
    }

    pub(crate) fn build_for(&self, kind: CompileKind) -> &Path {
        match kind {
            CompileKind::Host => &self.host_build,
            CompileKind::Target => &self.target_build,
        }
    }

    pub(crate) fn units_for(&self, kind: CompileKind) -> &Path {
        match kind {
            CompileKind::Host => &self.host_units,
            CompileKind::Target => &self.target_units,
        }
    }

    pub(crate) fn naming_for(&self, kind: CompileKind) -> &TargetNaming {
        match kind {
            CompileKind::Host => &self.host_naming,
            CompileKind::Target => &self.target_naming,
        }
    }
}

fn sets_split_debuginfo(args: &[String]) -> bool {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg.starts_with("-Csplit-debuginfo=") {
            return true;
        }
        if arg == "-C"
            && iter
                .next()
                .is_some_and(|next| next.starts_with("split-debuginfo="))
        {
            return true;
        }
    }
    false
}

/// One process to run.
#[derive(Clone, Debug)]
pub(crate) struct Invocation {
    pub(crate) program: PathBuf,
    /// `argv[0]` is the invoked name.
    pub(crate) argv: Vec<String>,
    pub(crate) cwd: PathBuf,
    pub(crate) env: BTreeMap<String, String>,
}

/// The artifacts a compile unit writes.
#[derive(Clone, Debug, Default)]
pub(crate) struct Artifacts {
    pub(crate) out_dir: PathBuf,
    pub(crate) rmeta: Option<PathBuf>,
    /// rlib, proc-macro `.so`, bin, test exe, or build-script binary.
    pub(crate) link: Option<PathBuf>,
    /// Root `cdylib` output (Build mode only).
    pub(crate) cdylib: Option<PathBuf>,
    /// Root `staticlib` output (Build mode only).
    pub(crate) staticlib: Option<PathBuf>,
    pub(crate) dep_info: PathBuf,
}

/// The build-script directory of a `CompileScript` unit.
pub(crate) fn script_dir(graph: &UnitGraph, layout: &Layout, unit: usize) -> PathBuf {
    layout.build_for(graph.units[unit].key.kind).join(format!(
        "{}-{}",
        graph.pkg(unit).manifest.name,
        graph.units[unit].extra
    ))
}

/// The checkout `OUT_DIR` of a `RunScript` unit (cargo's
/// depth). A shared run's `OUT_DIR` is the same tail under its run root.
pub(crate) fn out_dir(graph: &UnitGraph, layout: &Layout, run: usize) -> PathBuf {
    layout
        .build_for(graph.units[run].key.kind)
        .join(format!(
            "{}-{}",
            graph.pkg(run).manifest.name,
            graph.units[run].metadata
        ))
        .join("out")
}

/// The build-script binary a `RunScript` executes (cargo's hard-linked name).
pub(crate) fn script_bin(graph: &UnitGraph, layout: &Layout, compile: usize) -> PathBuf {
    script_dir(graph, layout, compile).join(format!(
        "build-script-build{}",
        std::env::consts::EXE_SUFFIX
    ))
}

/// The files a compile unit writes.
pub(crate) fn artifacts(graph: &UnitGraph, layout: &Layout, unit: usize) -> Artifacts {
    let u = &graph.units[unit];
    let crate_name = graph.crate_name(unit);
    let stem = format!("{crate_name}-{}", u.extra);
    let out_dir = match u.key.target {
        Target::BuildScript => script_dir(graph, layout, unit),
        _ => layout.deps_for(u.key.kind).to_path_buf(),
    };
    let dep_info = out_dir.join(format!("{stem}.d"));
    let lib_meta = out_dir.join(format!("lib{stem}.rmeta"));
    let naming = layout.naming_for(u.key.kind);
    let (rmeta, link, cdylib, staticlib) = match (u.key.target, u.key.mode) {
        (Target::Run, _) => (None, None, None, None),
        (_, UnitMode::Check | UnitMode::Clippy) => (Some(lib_meta), None, None, None),
        (Target::Lib, _) if graph.pkg(unit).is_proc_macro() => (
            None,
            Some(out_dir.join(target_artifact_name(
                &layout.host_naming,
                ArtifactKind::ProcMacro,
                &stem,
            ))),
            None,
            None,
        ),
        (Target::Lib, _) => {
            let rmeta = graph.is_pure_rlib(unit).then_some(lib_meta);
            let link = graph
                .has_rlib(unit)
                .then(|| out_dir.join(format!("lib{stem}.rlib")));
            let cdylib = graph
                .has_cdylib(unit)
                .then(|| out_dir.join(target_artifact_name(naming, ArtifactKind::Cdylib, &stem)));
            let staticlib = graph.has_staticlib(unit).then(|| {
                out_dir.join(target_artifact_name(naming, ArtifactKind::Staticlib, &stem))
            });
            (rmeta, link, cdylib, staticlib)
        }
        (Target::BuildScript, _) => (
            None,
            Some(out_dir.join(target_artifact_name(
                &layout.host_naming,
                ArtifactKind::Bin,
                &stem,
            ))),
            None,
            None,
        ),
        _ => (
            None,
            Some(out_dir.join(target_artifact_name(naming, ArtifactKind::Bin, &stem))),
            None,
            None,
        ),
    };
    Artifacts {
        out_dir,
        rmeta,
        link,
        cdylib,
        staticlib,
        dep_info,
    }
}

/// True when `consumer` reads only the metadata of `dep` (pipelining).
pub(crate) fn uses_rmeta(graph: &UnitGraph, consumer: usize, dep: usize) -> bool {
    if graph.pkg(dep).is_proc_macro() {
        return false;
    }
    let d = &graph.units[dep];
    if d.key.mode == UnitMode::Build && !graph.is_pure_rlib(dep) {
        return false;
    }
    let c = &graph.units[consumer];
    matches!(d.key.mode, UnitMode::Check | UnitMode::Clippy)
        || matches!(c.key.mode, UnitMode::Check | UnitMode::Clippy)
        || (graph.is_pure_rlib(consumer) && c.key.mode == UnitMode::Build)
}

/// The one file of `dep` that `consumer` reads.
pub(crate) fn dep_file(
    graph: &UnitGraph,
    layout: &Layout,
    consumer: usize,
    dep: usize,
) -> Option<PathBuf> {
    let art = artifacts(graph, layout, dep);
    if uses_rmeta(graph, consumer, dep) {
        art.rmeta.or(art.link)
    } else {
        art.link.or(art.rmeta)
    }
}

/// Make `dir` the only `-L dependency` directory of `argv`. rustc lists these
/// directories, so a listing by a macro cannot be told from its own, and the
/// shared ones hold the artifacts of every other unit.
#[cfg(target_os = "linux")]
pub(crate) fn search_only(argv: &mut Vec<String>, layout: &Layout, dir: &Path) {
    let arg = |dir: &Path| format!("dependency={}", dir.display());
    let shared = [arg(&layout.target_deps), arg(&layout.host_deps)];
    let mut own = Some(arg(dir));
    let mut out: Vec<String> = Vec::with_capacity(argv.len());
    for value in argv.drain(..) {
        if !shared.contains(&value) || out.last().is_none_or(|flag| flag != "-L") {
            out.push(value);
        } else if let Some(own) = own.take() {
            out.push(own);
        } else {
            out.pop();
        }
    }
    *argv = out;
}

/// True when the unit links: it needs every transitive rlib complete.
pub(crate) fn links(graph: &UnitGraph, unit: usize) -> bool {
    let u = &graph.units[unit];
    u.key.target != Target::Run && u.key.mode == UnitMode::Build && !graph.is_pure_rlib(unit)
}

/// Whether `unit` gets a `rustc-link-arg*` of `run` that names `target`.
pub(crate) fn link_arg_applies(
    graph: &UnitGraph,
    unit: usize,
    run: usize,
    target: &LinkArgTarget,
) -> bool {
    let u = &graph.units[unit];
    graph.units[run].key.pkg == u.key.pkg
        && match target {
            LinkArgTarget::All => true,
            LinkArgTarget::Bins => matches!(u.key.target, Target::Bin(_) | Target::BinTest(_)),
            LinkArgTarget::Bin(name) => matches!(
                u.key.target,
                Target::Bin(i) | Target::BinTest(i) if &graph.pkg(unit).manifest.bins[i].name == name
            ),
            LinkArgTarget::Tests => graph.is_integration_test(unit),
            LinkArgTarget::Examples => {
                matches!(u.key.target, Target::Example(_) | Target::ExampleTest(_))
            }
            LinkArgTarget::Cdylib => {
                u.root && u.key.target == Target::Lib && graph.has_cdylib(unit)
            }
            LinkArgTarget::Inert => false,
        }
}

/// True when this unit invokes `link.exe` (or `lld-link`) rather than `lib.exe`
/// / `llvm-ar`. A `/PDB` flag on a staticlib archive is rejected.
fn invokes_msvc_link_exe(graph: &UnitGraph, unit: usize) -> bool {
    let u = &graph.units[unit];
    if u.key.mode != UnitMode::Build || u.key.target == Target::Run {
        return false;
    }
    match u.key.target {
        Target::Bin(_)
        | Target::Example(_)
        | Target::BinTest(_)
        | Target::Test(_)
        | Target::ExampleTest(_)
        | Target::Bench(_)
        | Target::LibTest
        | Target::BuildScript => true,
        Target::Lib => {
            graph.pkg(unit).is_proc_macro()
                || graph.has_cdylib(unit)
                || graph
                    .effective_crate_types(unit)
                    .iter()
                    .any(|ty| ty == "dylib")
        }
        Target::Run => false,
    }
}

/// `-C link-arg=/PDB:<out>/<crate>-<extra>.pdb` for an MSVC link, or `None`.
fn msvc_pdb_link_arg(graph: &UnitGraph, layout: &Layout, unit: usize) -> Option<String> {
    let naming = layout.naming_for(graph.units[unit].key.kind);
    if naming.os != "windows" || naming.env != "msvc" || !invokes_msvc_link_exe(graph, unit) {
        return None;
    }
    let u = &graph.units[unit];
    let stem = format!("{}-{}", graph.crate_name(unit), u.extra);
    let pdb = artifacts(graph, layout, unit)
        .out_dir
        .join(format!("{stem}.pdb"));
    let text = pdb.to_string_lossy();
    if text.contains(' ') {
        Some(format!("link-arg=/PDB:\"{text}\""))
    } else {
        Some(format!("link-arg=/PDB:{text}"))
    }
}

/// cargo's `build_map`: per unit, the `RunScript` units whose link
/// directives reach it (`to_link`) and those whose dynamic search paths
/// reach its `LD_LIBRARY_PATH` (`plugins`).
pub(crate) struct BuildMap {
    pub(crate) to_link: Vec<Vec<usize>>,
    pub(crate) plugins: Vec<Vec<usize>>,
}

pub(crate) fn build_map(graph: &UnitGraph) -> BuildMap {
    let n = graph.units.len();
    let mut to_link: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut plugins: Vec<Vec<usize>> = vec![Vec::new(); n];
    for &unit in &graph.order {
        let mut list: Vec<usize> = Vec::new();
        let mut seen = BTreeSet::new();
        let mut plugin: Vec<usize> = Vec::new();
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
            let target_for_host = graph.target_for_host(d);
            if target_for_host {
                plugin.extend(to_link[d].iter().copied());
            } else if graph.units[d].key.target == Target::Lib {
                for &run in &to_link[d] {
                    if seen.insert(run) {
                        list.push(run);
                    }
                }
            }
        }
        to_link[unit] = list;
        plugins[unit] = plugin;
    }
    BuildMap { to_link, plugins }
}

fn pkg_env_for(
    m: &xqua_eco_rust::build_manifest::BuildManifest,
    env: &mut BTreeMap<String, String>,
) {
    xqua_os::env_upsert(
        env,
        "CARGO_MANIFEST_DIR",
        m.dir.to_string_lossy().into_owned(),
    );
    xqua_os::env_upsert(
        env,
        "CARGO_MANIFEST_PATH",
        m.manifest_path.to_string_lossy().into_owned(),
    );
    xqua_os::env_upsert(env, "CARGO_PKG_NAME", m.name.clone());
    xqua_os::env_upsert(env, "CARGO_PKG_VERSION", m.version.to_string());
    xqua_os::env_upsert(env, "CARGO_PKG_VERSION_MAJOR", m.version.major.to_string());
    xqua_os::env_upsert(env, "CARGO_PKG_VERSION_MINOR", m.version.minor.to_string());
    xqua_os::env_upsert(env, "CARGO_PKG_VERSION_PATCH", m.version.patch.to_string());
    xqua_os::env_upsert(env, "CARGO_PKG_VERSION_PRE", m.version.pre.to_string());
    for key in [
        "AUTHORS",
        "DESCRIPTION",
        "HOMEPAGE",
        "LICENSE",
        "LICENSE_FILE",
        "README",
        "REPOSITORY",
        "RUST_VERSION",
    ] {
        let value = m.package_fields.get(key).cloned().unwrap_or_default();
        xqua_os::env_upsert(env, &format!("CARGO_PKG_{key}"), value);
    }
}

fn pkg_env(graph: &UnitGraph, unit: usize, env: &mut BTreeMap<String, String>) {
    pkg_env_for(&graph.pkg(unit).manifest, env);
}

/// The source path rustc is given and the cwd: workspace-relative from the
/// workspace root for path packages inside it, else absolute from the
/// package directory.
fn source_and_cwd(plan: &EnginePlan, unit: usize) -> (String, PathBuf) {
    let graph = &plan.graph;
    let m = &graph.pkg(unit).manifest;
    let rel = match graph.units[unit].key.target {
        Target::Lib | Target::LibTest => m
            .lib
            .as_ref()
            .map(|lib| lib.path.clone())
            .unwrap_or_default(),
        Target::Bin(index) | Target::BinTest(index) => m.bins[index].path.clone(),
        Target::Example(index) | Target::ExampleTest(index) => m.examples[index].path.clone(),
        Target::Test(index) => m.tests[index].path.clone(),
        Target::Bench(index) => m.benches[index].path.clone(),
        Target::BuildScript => match &m.build {
            xqua_eco_rust::build_manifest::BuildScript::Path(path) => path.clone(),
            xqua_eco_rust::build_manifest::BuildScript::None => PathBuf::from("build.rs"),
        },
        Target::Run => PathBuf::new(),
    };
    let abs = m.dir.join(&rel);
    let root = &plan.inputs.workspace_root;
    if graph.pkg(unit).registry.is_none()
        && let Ok(inside) = abs.strip_prefix(root)
    {
        return (inside.to_string_lossy().into_owned(), root.clone());
    }
    (abs.to_string_lossy().into_owned(), m.dir.clone())
}

fn edition(graph: &UnitGraph, unit: usize) -> String {
    let m = &graph.pkg(unit).manifest;
    match graph.units[unit].key.target {
        Target::Lib | Target::LibTest => m
            .lib
            .as_ref()
            .map(|lib| lib.edition.clone())
            .unwrap_or_else(|| m.edition.clone()),
        Target::Bin(index) | Target::BinTest(index) => m.bins[index].edition.clone(),
        Target::Example(index) | Target::ExampleTest(index) => m.examples[index].edition.clone(),
        Target::Test(index) => m.tests[index].edition.clone(),
        Target::Bench(index) => m.benches[index].edition.clone(),
        _ => m.edition.clone(),
    }
}

pub(crate) fn plugin_search_paths(
    plan: &EnginePlan,
    layout: &Layout,
    plugins: &[usize],
    runs: &[Option<Directives>],
    include_toolchain_bin: bool,
) -> Vec<String> {
    let mut search = vec![layout.host_deps.to_string_lossy().into_owned()];
    if include_toolchain_bin
        && cfg!(windows)
        && let Some(bin) = toolchain_bin(plan)
    {
        search.push(bin.to_string_lossy().into_owned());
    }
    search.push(toolchain_lib(plan).to_string_lossy().into_owned());
    for &run in plugins {
        if let Some(Some(directives)) = runs.get(run) {
            for value in &directives.link_search {
                let path = search_path(value);
                if Path::new(path).starts_with(&layout.host_profile_dir)
                    || Path::new(path).starts_with(&layout.target_profile_dir)
                    || (!layout.store_runs.as_os_str().is_empty()
                        && Path::new(path).starts_with(&layout.store_runs))
                {
                    search.push(path.to_string());
                }
            }
        }
    }
    search
}

fn sorted_native_search_paths(
    layout: &Layout,
    to_link: &[usize],
    runs: &[Option<Directives>],
) -> Vec<String> {
    let mut library_paths: Vec<(u8, String)> = Vec::new();
    for &run in to_link {
        if let Some(Some(directives)) = runs.get(run) {
            for value in &directives.link_search {
                let class = u8::from(!layout.is_artifact(value));
                library_paths.push((class, value.clone()));
            }
        }
    }
    library_paths.sort_by_key(|(class, _)| *class);
    library_paths.into_iter().map(|(_, v)| v).collect()
}

pub(crate) fn bin_exes_map(
    plan: &EnginePlan,
    m: &xqua_eco_rust::build_manifest::BuildManifest,
    active_features: &[String],
) -> BTreeMap<String, PathBuf> {
    let mut out = BTreeMap::new();
    let bin_dir = plan.target_profile_dir();
    let naming = TargetNaming::from_cfgs(&plan.target_cfgs);
    for bin in &m.bins {
        if bin
            .required_features
            .iter()
            .all(|f| active_features.iter().any(|af| af == f))
        {
            let filename = target_artifact_name(&naming, ArtifactKind::Bin, &bin.name);
            out.insert(
                format!("CARGO_BIN_EXE_{}", bin.name),
                bin_dir.join(filename),
            );
        }
    }
    out
}

fn insert_bin_exes(
    plan: &EnginePlan,
    m: &xqua_eco_rust::build_manifest::BuildManifest,
    active_features: &[String],
    env: &mut BTreeMap<String, String>,
) {
    for (var, path) in bin_exes_map(plan, m, active_features) {
        xqua_os::env_upsert(env, &var, path.to_string_lossy().into_owned());
    }
}

/// Rust-linkable crate type for a non-root `[lib]` dependency unit.
/// Prefers `"lib"` over `"rlib"`, returning `None` when neither is declared.
pub(crate) fn rust_linkable_crate_type(crate_types: &[String]) -> Option<&'static str> {
    if crate_types.iter().any(|ty| ty == "lib") {
        Some("lib")
    } else if crate_types.iter().any(|ty| ty == "rlib") {
        Some("rlib")
    } else {
        None
    }
}

/// True when `unit` should compile with `-Zcodegen-backend=cranelift`.
pub(crate) fn uses_cranelift(plan: &EnginePlan, unit: usize) -> bool {
    if plan.dev_codegen.active != xqua_home::DevCodegen::Cranelift {
        return false;
    }
    let graph = &plan.graph;
    let u = &graph.units[unit];
    if u.key.mode != UnitMode::Build {
        return false;
    }
    if plan.explicit_target && u.key.kind == CompileKind::Host {
        return false;
    }
    if u.key.profile.base_release || u.key.profile.opt_level != "0" {
        return false;
    }
    if !matches!(u.lto, Lto::Off | Lto::OnlyObject | Lto::ObjectAndBitcode) {
        return false;
    }
    if matches!(u.key.target, Target::BuildScript | Target::Run) {
        return false;
    }
    if graph.pkg(unit).is_proc_macro() || graph.target_for_host(unit) {
        return false;
    }
    let cfgs = if u.key.kind == CompileKind::Host {
        &plan.host_cfgs
    } else {
        &plan.target_cfgs
    };
    matches!(
        TargetNaming::from_cfgs(cfgs).arch.as_str(),
        "x86_64" | "aarch64"
    )
}

/// True when `path` is a standard system compiler directory rather than a
/// project or test wrapper directory on `PATH`.
#[cfg(target_os = "linux")]
fn is_standard_system_cc(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    matches!(
        parent.to_str(),
        Some("/usr/bin" | "/bin" | "/usr/local/bin" | "/usr/sbin" | "/sbin")
    ) || parent.to_string_lossy().starts_with("/nix/store/")
}

#[cfg(target_os = "linux")]
fn custom_linker_flag_present(args: &[String]) -> bool {
    args.iter().any(|arg| {
        let lower = arg.as_str();
        lower.contains("linker=")
            || lower.contains("-fuse-ld=")
            || lower.contains("-ld-path=")
            || lower.contains("linker-features=")
            || lower.starts_with("-B")
            || lower.contains("link-arg=-B")
            || lower.contains("link-args=")
    })
}

/// Return `<sysroot>/lib/rustlib/<HOST_TRIPLE>/bin/gcc-ld` when stable sysroot
/// `rust-lld` can be auto-selected safely for a Linux linking unit.
fn auto_linux_lld_dir(
    plan: &EnginePlan,
    unit: usize,
    to_link: &[usize],
    runs: &[Option<Directives>],
) -> Option<PathBuf> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (plan, unit, to_link, runs);
        None
    }
    #[cfg(target_os = "linux")]
    {
        let graph = &plan.graph;
        let u = &graph.units[unit];
        if !links(graph, unit) {
            return None;
        }
        let target = match u.key.kind {
            CompileKind::Host => HOST_TRIPLE,
            CompileKind::Target => plan.target.as_str(),
        };
        if !target.contains("-unknown-linux-") {
            return None;
        }
        if xqua_os::env_get(&plan.caller_env, "XQUA_AUTO_LLD") == Some("0") {
            return None;
        }
        if plan.linker_for(u.key.kind).is_some() {
            return None;
        }
        if custom_linker_flag_present(&u.key.extra_rustc_args)
            || custom_linker_flag_present(plan.rustflags_for(u.key.kind))
        {
            return None;
        }
        for &run in to_link {
            if let Some(Some(directives)) = runs.get(run)
                && directives.link_args.iter().any(|(t, arg)| {
                    link_arg_applies(graph, unit, run, t)
                        && (arg.contains("-fuse-ld=")
                            || arg.contains("-ld-path=")
                            || arg.starts_with("-B"))
                })
            {
                return None;
            }
        }
        let path_var = xqua_os::env_get(&plan.default_env, "PATH").unwrap_or_default();
        let cc = std::env::split_paths(path_var)
            .map(|dir| dir.join("cc"))
            .find(|cand| cand.is_file())?;
        if !is_standard_system_cc(&cc) {
            return None;
        }
        let bin_dir = plan
            .sysroot
            .join("lib")
            .join("rustlib")
            .join(HOST_TRIPLE)
            .join("bin");
        let gcc_ld = bin_dir.join("gcc-ld");
        if bin_dir.join("rust-lld").is_file() && gcc_ld.join("ld.lld").is_file() {
            Some(gcc_ld)
        } else {
            None
        }
    }
}

/// The rustc invocation of a compile unit. `runs[r]` holds the directives
/// of every finished `RunScript` unit `r` and `outs[r]` its `OUT_DIR`.
pub(crate) fn compile(
    plan: &EnginePlan,
    layout: &Layout,
    map: &BuildMap,
    unit: usize,
    runs: &[Option<Directives>],
    outs: &[PathBuf],
) -> Invocation {
    let graph = &plan.graph;
    let u = &graph.units[unit];
    let pkg = graph.pkg(unit);
    let m = &pkg.manifest;
    let profile = &u.key.profile;
    let art = artifacts(graph, layout, unit);
    let (source, cwd) = source_and_cwd(plan, unit);
    let is_clippy = u.key.mode == UnitMode::Clippy;
    let mut a: Vec<String> = if is_clippy {
        vec![
            "clippy-driver".into(),
            plan.inputs.toolchain.rustc.to_string_lossy().into_owned(),
        ]
    } else {
        vec!["rustc".into()]
    };
    let mut push = |items: &[&str]| a.extend(items.iter().map(|s| s.to_string()));
    push(&["--crate-name", &graph.crate_name(unit)]);
    push(&[&format!("--edition={}", edition(graph, unit))]);
    push(&[&source]);
    push(&[
        "--error-format=json",
        "--json=diagnostic-rendered-ansi,artifacts,future-incompat",
    ]);
    let is_test = matches!(
        u.key.target,
        Target::LibTest | Target::BinTest(_) | Target::Test(_) | Target::ExampleTest(_)
    );
    let is_bench_harness = matches!(
        u.key.target,
        Target::Bench(index) if m.benches[index].harness
    );
    let harness = match u.key.target {
        Target::LibTest => m.lib.as_ref().is_none_or(|lib| lib.harness),
        Target::BinTest(index) => m.bins[index].harness,
        Target::Test(index) => m.tests[index].harness,
        Target::ExampleTest(index) => m.examples[index].harness,
        Target::Bench(index) => m.benches[index].harness,
        _ => false,
    };
    if !is_test && !is_bench_harness {
        for ty in &graph.effective_crate_types(unit) {
            push(&["--crate-type", ty]);
        }
    }
    push(&[&format!("--emit={}", u.emit)]);
    if pkg.is_proc_macro() && u.key.target == Target::Lib {
        push(&["-C", "prefer-dynamic"]);
    }
    if profile.opt_level != "0" {
        push(&["-C", &format!("opt-level={}", profile.opt_level)]);
    }
    let omit_panic = u.host_only
        || (plan.explicit_target && u.key.kind == CompileKind::Host)
        || graph.target_for_host(unit);
    if profile.panic != "unwind" && !omit_panic {
        push(&["-C", &format!("panic={}", profile.panic)]);
    }
    match &u.lto {
        Lto::Run(None) => push(&["-C", "lto"]),
        Lto::Run(Some(kind)) => push(&["-C", &format!("lto={kind}")]),
        Lto::Off => push(&["-C", "lto=off", "-C", "embed-bitcode=no"]),
        Lto::OnlyBitcode => push(&["-C", "linker-plugin-lto"]),
        Lto::OnlyObject => push(&["-C", "embed-bitcode=no"]),
        Lto::ObjectAndBitcode => {}
    }
    if let Some(cgu) = profile.codegen_units {
        push(&["-C", &format!("codegen-units={cgu}")]);
    }
    if profile.debuginfo_on() {
        push(&["-C", &format!("debuginfo={}", profile.debuginfo)]);
        if layout.naming_for(u.key.kind).os == "macos"
            && !sets_split_debuginfo(&u.key.extra_rustc_args)
            && !sets_split_debuginfo(plan.rustflags_for(u.key.kind))
        {
            push(&["-C", "split-debuginfo=unpacked"]);
        }
    }
    let lints = lint_flags(m);
    a.extend(lints);
    let mut push = |items: &[&str]| a.extend(items.iter().map(|s| s.to_string()));
    let (da, oc) = (profile.debug_assertions, profile.overflow_checks);
    if profile.opt_level != "0" {
        if da {
            push(&["-C", "debug-assertions=on"]);
            if !oc {
                push(&["-C", "overflow-checks=off"]);
            }
        } else if oc {
            push(&["-C", "overflow-checks=on"]);
        }
    } else if !da {
        push(&["-C", "debug-assertions=off"]);
        if oc {
            push(&["-C", "overflow-checks=on"]);
        }
    } else if !oc {
        push(&["-C", "overflow-checks=off"]);
    }
    if is_test {
        if harness {
            push(&["--test"]);
        } else {
            push(&["--cfg", "test"]);
        }
    } else if is_bench_harness {
        push(&["--test"]);
    }
    for feature in &u.key.features {
        push(&["--cfg", &format!("feature=\"{feature}\"")]);
    }
    push(&["--check-cfg", "cfg(docsrs,test)"]);
    let declared: Vec<String> = declared_features(m)
        .iter()
        .map(|f| format!("\"{f}\""))
        .collect();
    push(&[
        "--check-cfg",
        &format!("cfg(feature, values({}))", declared.join(", ")),
    ]);
    push(&["-C", &format!("metadata={}", u.metadata)]);
    push(&["-C", &format!("extra-filename=-{}", u.extra)]);
    push(&["--out-dir", &art.out_dir.to_string_lossy()]);
    // `--out-dir` stays the shared deps dir so artifact discovery, `--extern`,
    // and uplift keep one path. `-C extra-filename` already uniquifies `/OUT`.
    // rustc 1.97's MSVC linker passes `/DEBUG` without `/PDB`, so `link.exe`
    // opens the crate-named PDB from the objects (`deps/<crate>.pdb`) and
    // parallel units of one package collide (LNK1104). A per-unit `/PDB`
    // matches the hashed stem and wins over that default. User `link-arg`s
    // and rustflags are appended later, so an explicit `/PDB` still overrides.
    if let Some(pdb_arg) = msvc_pdb_link_arg(graph, layout, unit) {
        push(&["-C", &pdb_arg]);
    }
    if u.key.kind == CompileKind::Target {
        push(&["--target", &plan.target]);
    }
    if profile.strip != "none" && !profile.strip.is_empty() {
        push(&["-C", &format!("strip={}", profile.strip)]);
    }
    match u.key.kind {
        CompileKind::Target => {
            push(&[
                "-L",
                &format!("dependency={}", layout.target_deps.display()),
            ]);
            if layout.host_deps != layout.target_deps {
                push(&["-L", &format!("dependency={}", layout.host_deps.display())]);
            }
        }
        CompileKind::Host => {
            push(&["-L", &format!("dependency={}", layout.host_deps.display())]);
        }
    }
    for dep in &u.deps {
        let Some(name) = &dep.extern_name else {
            continue;
        };
        if let Some(file) = dep_file(graph, layout, unit, dep.unit) {
            push(&["--extern", &format!("{name}={}", file.display())]);
        }
    }
    if pkg.is_proc_macro() && matches!(u.key.target, Target::Lib | Target::LibTest) {
        push(&["--extern", "proc_macro"]);
    }
    if pkg.registry.is_some() {
        push(&["--cap-lints", "warn"]);
    }
    // Native dependencies: every -L (artifact paths first, stable), then per
    // script the own package's -l and link args.
    let to_link = &map.to_link[unit];
    for value in sorted_native_search_paths(layout, to_link, runs) {
        push(&["-L", &value]);
    }
    let pass_l = matches!(u.key.target, Target::Lib | Target::LibTest) || m.lib.is_none();
    for &run in to_link {
        let Some(Some(directives)) = runs.get(run) else {
            continue;
        };
        let own = graph.units[run].key.pkg == u.key.pkg;
        if own && pass_l && u.key.target != Target::BuildScript {
            for lib in &directives.link_libs {
                push(&["-l", lib]);
            }
        }
        for (target, arg) in &directives.link_args {
            if link_arg_applies(graph, unit, run, target) {
                push(&["-C", &format!("link-arg={arg}")]);
            }
        }
    }
    let own_run = if u.key.target == Target::BuildScript {
        None
    } else {
        graph.own_run(unit)
    };
    let own_directives = own_run.and_then(|run| runs.get(run).cloned().flatten());
    if let Some(directives) = &own_directives {
        for cfg in &directives.cfgs {
            push(&["--cfg", cfg]);
        }
        for cfg in &directives.check_cfgs {
            push(&["--check-cfg", cfg]);
        }
    }
    if pkg.registry.is_none() {
        if m.dir.starts_with(&plan.inputs.workspace_root) {
            push(&[
                "--remap-path-prefix",
                &format!("{}=/xq/ws", plan.inputs.workspace_root.display()),
            ]);
        } else {
            push(&[
                "--remap-path-prefix",
                &format!("{}=/xq/pkg", m.dir.display()),
            ]);
        }
    } else {
        // The crate id stays out of the text, so outputs show the same short
        // path as before. A crate can compile a file of one that gave it the
        // path as a `DEP_*` value.
        //
        // `ceiling: a file of any other crate shows its real path, because
        // one argument for each crate of the closure is too long for Windows,
        // revisit: when rustc reads its arguments from a file`.
        let mut dirs = BTreeSet::from([m.dir.parent()]);
        for run in own_run.map_or_else(Vec::new, |run| graph.links_providers(run)) {
            let provider = graph.pkg(run);
            if provider.registry.is_some() {
                dirs.insert(provider.manifest.dir.parent());
            }
        }
        for top in dirs.into_iter().flatten() {
            push(&[
                "--remap-path-prefix",
                &format!("{}=/xq/vendor", top.display()),
            ]);
        }
    }
    if let Some(linker) = plan.linker_for(u.key.kind) {
        a.push("-C".into());
        a.push(format!("linker={}", linker.arg));
    } else if let Some(gcc_ld) = auto_linux_lld_dir(plan, unit, to_link, runs) {
        a.push("-C".into());
        a.push(format!("link-arg=-B{}", gcc_ld.display()));
        a.push("-C".into());
        a.push("link-arg=-fuse-ld=lld".into());
    }
    if uses_cranelift(plan, unit) {
        a.push("-Z".into());
        a.push("codegen-backend=cranelift".into());
    }
    a.extend(u.key.extra_rustc_args.iter().cloned());
    a.extend(plan.rustflags_for(u.key.kind).iter().cloned());
    if is_clippy {
        a.extend(plan.args.clippy_args.iter().cloned());
    }

    let mut env = unit_base_env(plan);
    if let Some(cargo) = cargo_exe(plan) {
        xqua_os::env_upsert(&mut env, "CARGO", cargo);
    } else {
        xqua_os::env_remove(&mut env, "CARGO");
    }
    xqua_os::env_upsert(&mut env, "CARGO_CRATE_NAME", graph.crate_name(unit));
    pkg_env(graph, unit, &mut env);
    if u.primary {
        xqua_os::env_upsert(&mut env, "CARGO_PRIMARY_PACKAGE", "1".into());
    }
    if let Target::Bin(index) | Target::BinTest(index) = u.key.target {
        xqua_os::env_upsert(&mut env, "CARGO_BIN_NAME", m.bins[index].name.clone());
    }
    if graph.is_integration_test(unit) {
        insert_bin_exes(plan, m, &u.key.features, &mut env);
        xqua_os::env_upsert(
            &mut env,
            "CARGO_TARGET_TMPDIR",
            plan.target_dir().join("tmp").to_string_lossy().into_owned(),
        );
    }
    if let Some(run) = own_run {
        xqua_os::env_upsert(
            &mut env,
            "OUT_DIR",
            outs[run].to_string_lossy().into_owned(),
        );
    }
    if let Some(directives) = &own_directives {
        for (name, value) in &directives.envs {
            xqua_os::env_upsert(&mut env, name, value.clone());
        }
    }
    apply_unit_config_env(plan, &mut env);
    let dylib_var = dylib_path_envvar();
    let mut search = plugin_search_paths(plan, layout, &map.plugins[unit], runs, true);
    if cfg!(windows)
        && let Some(existing) = xqua_os::env_get(&env, dylib_var)
        && !existing.is_empty()
    {
        search.push(existing.to_string());
    }
    xqua_os::env_upsert(&mut env, dylib_var, search.join(dylib_path_sep()));
    xqua_os::env_upsert(&mut env, "CARGO_MAKEFLAGS", layout.jobserver_auth.clone());
    let program = if is_clippy {
        let driver = plan
            .clippy_driver
            .as_ref()
            .expect("clippy_driver resolved in plan");
        xqua_os::env_upsert(
            &mut env,
            "RUSTC_WORKSPACE_WRAPPER",
            driver.to_string_lossy().into_owned(),
        );
        driver.clone()
    } else {
        plan.inputs.toolchain.rustc.clone()
    };
    Invocation {
        program,
        argv: a,
        cwd,
        env,
    }
}

/// `TERM` of every compiler and build script process. They write to pipes, so
/// the caller's terminal is no input of theirs, and forwarding it would build
/// everything again for each kind of terminal.
pub(crate) const UNIT_TERM: &str = "dumb";

/// The fixed environment every unit starts from.
fn unit_base_env(plan: &EnginePlan) -> BTreeMap<String, String> {
    let mut env = plan.default_env.clone();
    xqua_os::env_upsert(&mut env, "TERM", UNIT_TERM.into());
    env
}

/// Apply the `[env]` tables of the cargo config. An unforced entry yields to
/// the caller's value, except `TERM`: units never see the caller's.
fn apply_unit_config_env(plan: &EnginePlan, env: &mut BTreeMap<String, String>) {
    let kept = xqua_os::env_get(env, "TERM").map(str::to_string);
    for (name, value) in &plan.config_env {
        xqua_os::env_upsert(env, name, value.clone());
    }
    if let Some(term) = plan.config_term.clone().or(kept) {
        xqua_os::env_upsert(env, "TERM", term);
    }
}

/// Every feature name cargo declares for `--check-cfg`: `[features]` keys
/// plus the implicit feature of each optional dependency that no feature
/// names as `dep:<name>`.
fn declared_features(m: &xqua_eco_rust::build_manifest::BuildManifest) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = m.features.keys().cloned().collect();
    for entry in m.deps.iter().filter(|entry| entry.optional) {
        if crate::features::is_implicit_optional_feature(m, &entry.name) {
            out.insert(entry.name.clone());
        }
    }
    out
}

/// `CARGO` as cargo sets it when `bin/cargo` exists in the toolchain; `None`
/// for a Cargo-less toolchain so no nonexistent path enters the environment.
pub(crate) fn cargo_exe(plan: &EnginePlan) -> Option<String> {
    let cargo = plan.inputs.toolchain.cargo.as_ref()?;
    let resolved = std::fs::canonicalize(cargo)
        .map(xqua_os::simplify_windows_verbatim)
        .unwrap_or_else(|_| cargo.clone());
    Some(resolved.to_string_lossy().into_owned())
}

/// `<toolchain>/bin`, holding `rustc_driver-*.dll` on Windows.
fn toolchain_bin(plan: &EnginePlan) -> Option<PathBuf> {
    plan.inputs.toolchain.rustc.parent().map(Path::to_path_buf)
}

/// `<toolchain>/lib`, the entry rustup's proxy appends to cargo's
/// dynamic library search path (the sysroot's for a rustup toolchain).
fn toolchain_lib(plan: &EnginePlan) -> PathBuf {
    plan.inputs
        .toolchain
        .rustc
        .parent()
        .and_then(Path::parent)
        .map(|root| root.join("lib"))
        .unwrap_or_else(|| plan.sysroot.join("lib"))
}

fn join_paths(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|path| path.to_string_lossy())
        .collect::<Vec<_>>()
        .join(dylib_path_sep())
}

/// Execution environment of a `RunScript` unit, plus the mode-invariant
/// dynamic library search path and `xqua-cc` identity used to key `bs_pre`.
pub(crate) struct ScriptEnv {
    /// Exact cargo 1.97.1 environment passed to the spawned build script.
    pub(crate) exec: BTreeMap<String, String>,
    /// Mode-invariant `(envvar, value)` for `bs_pre` keying when xqua
    /// synthesized the host dynamic library search path. `None` when
    /// `plan.config_env` explicitly sets that envvar, in which case `exec` is
    /// keyed verbatim.
    pub(crate) keyed_dylib_path: Option<(String, String)>,
    /// Mode-invariant `(envvar, value)` for `xqua-cc` / `xqua-c++` (`CC` ->
    /// `xqua-cc:<real_cc_digest>`) so `bs_pre` stays portable and independent
    /// of the `xqua` binary path.
    pub(crate) keyed_cc: Vec<(String, String)>,
}

impl ScriptEnv {
    pub(crate) fn keyed_norm(&self, tokens: &crate::keys::Tokens) -> BTreeMap<String, String> {
        let mut norm = tokens.env(&self.exec, crate::keys::SCRIPT_ENV_UNKEYED);
        if let Some((var, value)) = &self.keyed_dylib_path {
            xqua_os::env_upsert(&mut norm, var, tokens.apply(value));
        }
        for (var, value) in &self.keyed_cc {
            xqua_os::env_upsert(&mut norm, var, value.clone());
        }
        norm
    }
}

/// Optional `xqua-cc` / `SDKROOT` overlay applied to a `Target::Run` `ScriptEnv`.
#[derive(Clone, Debug, Default)]
pub(crate) struct ScriptCcOverlay {
    pub(crate) xqua_cc_bin: Option<PathBuf>,
    pub(crate) xqua_cxx_bin: Option<PathBuf>,
    pub(crate) real_cc: Option<PathBuf>,
    pub(crate) real_cc_digest: Option<String>,
    pub(crate) real_cxx: Option<PathBuf>,
    pub(crate) real_cxx_digest: Option<String>,
    pub(crate) macos_sdk_root: Option<String>,
    pub(crate) skip_probe_dsym: bool,
}

pub(crate) fn apply_script_cc_overlay(
    script_env: &mut ScriptEnv,
    overlay: &ScriptCcOverlay,
    target_triple: &str,
    cache_dir: Option<&Path>,
) {
    let target_env_suffix = target_triple.replace('-', "_");
    let cc_set = ["CC", "HOST_CC", &format!("CC_{target_env_suffix}")]
        .iter()
        .any(|k| xqua_os::env_get(&script_env.exec, k).is_some());
    let cxx_set = ["CXX", "HOST_CXX", &format!("CXX_{target_env_suffix}")]
        .iter()
        .any(|k| xqua_os::env_get(&script_env.exec, k).is_some());

    if !cc_set
        && let Some(shim) = &overlay.xqua_cc_bin
        && let Some(real_cc) = &overlay.real_cc
    {
        xqua_os::env_upsert(
            &mut script_env.exec,
            "CC",
            shim.to_string_lossy().into_owned(),
        );
        xqua_os::env_upsert(
            &mut script_env.exec,
            "XQUA_CC_REAL_CC",
            real_cc.to_string_lossy().into_owned(),
        );
        if let Some(digest) = &overlay.real_cc_digest {
            xqua_os::env_upsert(
                &mut script_env.exec,
                "XQUA_CC_REAL_CC_DIGEST",
                digest.clone(),
            );
        }
        let keyed_val = format!(
            "xqua-cc:{}",
            overlay.real_cc_digest.as_deref().unwrap_or("unknown")
        );
        script_env.keyed_cc.push(("CC".to_string(), keyed_val));
    }

    if !cxx_set
        && let Some(shim) = &overlay.xqua_cxx_bin
        && let Some(real_cxx) = &overlay.real_cxx
    {
        xqua_os::env_upsert(
            &mut script_env.exec,
            "CXX",
            shim.to_string_lossy().into_owned(),
        );
        xqua_os::env_upsert(
            &mut script_env.exec,
            "XQUA_CC_REAL_CXX",
            real_cxx.to_string_lossy().into_owned(),
        );
        if let Some(digest) = &overlay.real_cxx_digest {
            xqua_os::env_upsert(
                &mut script_env.exec,
                "XQUA_CC_REAL_CXX_DIGEST",
                digest.clone(),
            );
        }
        let keyed_val = format!(
            "xqua-cxx:{}",
            overlay.real_cxx_digest.as_deref().unwrap_or("unknown")
        );
        script_env.keyed_cc.push(("CXX".to_string(), keyed_val));
    }

    if overlay.skip_probe_dsym {
        xqua_os::env_upsert(
            &mut script_env.exec,
            "XQUA_CC_MACOS_SKIP_PROBE_DSYM",
            "1".to_string(),
        );
    }

    if let Some(sdk) = &overlay.macos_sdk_root
        && xqua_os::env_get(&script_env.exec, "SDKROOT").is_none()
        && target_triple.contains("apple")
    {
        xqua_os::env_upsert(&mut script_env.exec, "SDKROOT", sdk.clone());
    }

    if let Some(dir) = cache_dir {
        xqua_os::env_upsert(
            &mut script_env.exec,
            "XQUA_CC_CACHE_DIR",
            dir.to_string_lossy().into_owned(),
        );
    }
}

/// The environment of a `RunScript` unit, as cargo sets it. `runs` holds the
/// directives of finished runs, for `DEP_<LINKS>_<KEY>`; `out` is its
/// `OUT_DIR` and `num_jobs` its `NUM_JOBS` (`[jobs].cpu` for a portable run,
/// so a shared run's key does not depend on `-j`).
pub(crate) fn script_env(
    plan: &EnginePlan,
    layout: &Layout,
    run: usize,
    runs: &[Option<Directives>],
    out: &Path,
    num_jobs: u32,
) -> ScriptEnv {
    let graph = &plan.graph;
    let u = &graph.units[run];
    let m = &graph.pkg(run).manifest;
    let profile = &u.key.profile;
    let mut env = unit_base_env(plan);
    if let Some(cargo) = cargo_exe(plan) {
        xqua_os::env_upsert(&mut env, "CARGO", cargo);
    } else {
        xqua_os::env_remove(&mut env, "CARGO");
    }
    pkg_env(graph, run, &mut env);
    if let Some(links) = &m.links {
        xqua_os::env_upsert(&mut env, "CARGO_MANIFEST_LINKS", links.clone());
    }
    for feature in &u.key.features {
        xqua_os::env_upsert(
            &mut env,
            &format!("CARGO_FEATURE_{}", envify(feature)),
            "1".into(),
        );
    }
    let is_host = u.key.kind == CompileKind::Host;
    let unit_target = if is_host {
        HOST_TRIPLE
    } else {
        plan.target.as_str()
    };
    let cfgs = if is_host {
        &plan.host_cfgs
    } else {
        &plan.target_cfgs
    };
    xqua_os::env_upsert(&mut env, "CARGO_CFG_FEATURE", u.key.features.join(","));
    for (name, value) in cfg_env(cfgs, profile.debug_assertions) {
        xqua_os::env_upsert(&mut env, &name, value);
    }
    xqua_os::env_upsert(
        &mut env,
        "CARGO_ENCODED_RUSTFLAGS",
        plan.rustflags_for(u.key.kind).join("\x1f"),
    );
    xqua_os::env_upsert(
        &mut env,
        "DEBUG",
        if profile.debuginfo_on() {
            "true"
        } else {
            "false"
        }
        .into(),
    );
    xqua_os::env_upsert(&mut env, "HOST", HOST_TRIPLE.into());
    xqua_os::env_upsert(&mut env, "TARGET", unit_target.into());
    let host_lib = plan
        .sysroot
        .join("lib/rustlib")
        .join(HOST_TRIPLE)
        .join("lib");
    // cargo 1.97.1 puts the host profile dir first for `build` and `test`
    // commands (oracle probe: `check` and `clippy` omit it, `build`/`test`
    // keep it). The keyed path omits that prefix so `check`, `clippy`, and
    // `build` share one `bs_pre`.
    let dylib_var = dylib_path_envvar();
    let sep = dylib_path_sep();
    let mut base_search = vec![layout.host_deps.clone(), host_lib];
    if cfg!(windows)
        && let Some(bin) = toolchain_bin(plan)
    {
        base_search.push(bin);
    }
    base_search.push(toolchain_lib(plan));
    let mut base_dylib = join_paths(&base_search);
    if cfg!(windows)
        && let Some(existing) = xqua_os::env_get(&env, dylib_var)
        && !existing.is_empty()
    {
        base_dylib.push_str(sep);
        base_dylib.push_str(existing);
    }
    let exec_dylib = if !matches!(plan.args.mode, crate::Mode::Check | crate::Mode::Clippy) {
        format!("{}{sep}{base_dylib}", layout.host_profile_dir.display())
    } else {
        base_dylib.clone()
    };
    xqua_os::env_upsert(&mut env, dylib_var, exec_dylib);
    xqua_os::env_upsert(&mut env, "NUM_JOBS", num_jobs.to_string());
    xqua_os::env_upsert(&mut env, "OPT_LEVEL", profile.opt_level.clone());
    xqua_os::env_upsert(&mut env, "OUT_DIR", out.to_string_lossy().into_owned());
    xqua_os::env_upsert(&mut env, "PROFILE", profile.cargo_profile_env().into());
    xqua_os::env_upsert(
        &mut env,
        "RUSTC",
        plan.inputs.toolchain.rustc.to_string_lossy().into_owned(),
    );
    xqua_os::env_upsert(
        &mut env,
        "RUSTDOC",
        plan.rustdoc.to_string_lossy().into_owned(),
    );
    // Cargo sets no `RUSTFMT`, and a script then finds the rustup proxy on
    // `PATH`, which the sandbox denies along with the rest of the cargo home.
    // A caller's own `RUSTFMT` is not forwarded. `[env]` still wins below.
    if let Some(rustfmt) = &plan.rustfmt {
        xqua_os::env_upsert(&mut env, "RUSTFMT", rustfmt.to_string_lossy().into_owned());
    }
    for dep in &u.deps {
        let d = dep.unit;
        if graph.units[d].key.target != Target::Run || graph.units[d].key.pkg == u.key.pkg {
            continue;
        }
        let Some(links) = &graph.pkg(d).manifest.links else {
            continue;
        };
        if let Some(Some(directives)) = runs.get(d) {
            for (key, value) in &directives.metadata {
                xqua_os::env_upsert(
                    &mut env,
                    &format!("DEP_{}_{}", envify(links), envify(key)),
                    value.clone(),
                );
            }
        }
    }
    for (name, value) in &plan.flags.cross_script_env {
        xqua_os::env_upsert(&mut env, name, value.clone());
    }
    apply_unit_config_env(plan, &mut env);
    xqua_os::env_upsert(&mut env, "CARGO_MAKEFLAGS", layout.jobserver_auth.clone());
    if layout.naming_for(u.key.kind).env != "msvc" {
        let flags = format!(
            "-ffile-prefix-map={}=/xq/pkg -ffile-prefix-map={}=/xq/out",
            m.dir.display(),
            out.display()
        );
        for var in ["CFLAGS", "CXXFLAGS"] {
            let merged = match xqua_os::env_get(&env, var) {
                Some(existing) if !existing.is_empty() => format!("{existing} {flags}"),
                _ => flags.clone(),
            };
            xqua_os::env_upsert(&mut env, var, merged);
        }
    }
    let keyed_dylib_path = xqua_os::env_get(&plan.config_env, dylib_var)
        .is_none()
        .then(|| (dylib_var.to_string(), base_dylib));
    ScriptEnv {
        exec: env,
        keyed_dylib_path,
        keyed_cc: Vec::new(),
    }
}

const SAFE_TEST_ENV_RUST_VARS: &[&str] = &[
    "NO_COLOR",
    "RUST_BACKTRACE",
    "RUST_LOG",
    "RUST_TEST_THREADS",
    "RUST_TEST_NOCAPTURE",
];

const VOLATILE_TEST_ENV_VARS: &[&str] = &["PWD", "SHLVL", "_", "OLDPWD", "RANDOM", IN_ACTION_ENV];

const RESERVED_ALLOWLIST_ENV_VARS: &[&str] =
    &[IN_ACTION_ENV, "LD_PRELOAD", "DYLD_INSERT_LIBRARIES"];

/// Resolved runtime environment and isolation metadata for a test suite or doctest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedTestEnv {
    pub(crate) exec: BTreeMap<String, String>,
    pub(crate) env_isolated: bool,
    pub(crate) isolation_mode: TestEnvIsolation,
    /// Each run gets an empty `HOME`; `exec` names a path that stands for it.
    pub(crate) own_home: Option<OwnHome>,
}

fn strip_volatile_env(env: &mut BTreeMap<String, String>) {
    for &key in VOLATILE_TEST_ENV_VARS {
        xqua_os::env_remove(env, key);
    }
}

/// Make `dir` the temp directory of a program that runs with `env`.
pub(crate) fn set_temp_dir(env: &mut BTreeMap<String, String>, dir: &Path) {
    let dir = dir.to_string_lossy().into_owned();
    if cfg!(windows) {
        xqua_os::env_upsert(env, "TEMP", dir.clone());
        xqua_os::env_upsert(env, "TMP", dir);
    } else {
        xqua_os::env_upsert(env, "TMPDIR", dir);
    }
}

fn is_reserved_allowlist_key(key: &str) -> bool {
    RESERVED_ALLOWLIST_ENV_VARS
        .iter()
        .any(|reserved| key.eq_ignore_ascii_case(reserved))
}

/// Resolve the runtime environment for an ephemeral test binary or `rustdoc --test`
/// according to `Purpose` and `[test].env_isolation`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_test_env(
    plan: &EnginePlan,
    layout: &Layout,
    pkg_idx: usize,
    crate_name: &str,
    own_run: Option<usize>,
    plugins: &[usize],
    runs: &[Option<Directives>],
    outs: &[PathBuf],
    active_features: &[String],
    is_integration_test: bool,
    scratch_dir: Option<&Path>,
) -> ResolvedTestEnv {
    let isolation_mode = match plan.ctx.purpose {
        Purpose::Gate => TestEnvIsolation::Strict,
        Purpose::Dev => plan.test_policy.config.env_isolation,
    };
    let (mut env, env_isolated) = match (plan.ctx.purpose, isolation_mode) {
        (Purpose::Gate, _) => {
            let mut base = plan.default_env.clone();
            strip_volatile_env(&mut base);
            (base, true)
        }
        (Purpose::Dev, TestEnvIsolation::Fingerprint) => {
            let mut base = plan.caller_env.clone();
            xqua_os::env_remove(&mut base, IN_ACTION_ENV);
            (base, true)
        }
        (Purpose::Dev, TestEnvIsolation::Strict) => {
            let mut base = plan.default_env.clone();
            strip_volatile_env(&mut base);
            for &var in SAFE_TEST_ENV_RUST_VARS {
                if let Some(val) = xqua_os::env_get(&plan.caller_env, var) {
                    xqua_os::env_upsert(&mut base, var, val.to_string());
                }
            }
            for allow in &plan.test_policy.config.env_allowlist {
                if is_reserved_allowlist_key(allow) {
                    continue;
                }
                if let Some(val) = xqua_os::env_get(&plan.caller_env, allow) {
                    xqua_os::env_upsert(&mut base, allow, val.to_string());
                }
            }
            (base, true)
        }
        (Purpose::Dev, TestEnvIsolation::Inherit) => {
            let mut base = plan.caller_env.clone();
            xqua_os::env_remove(&mut base, IN_ACTION_ENV);
            (base, false)
        }
    };

    let m = &plan.graph.packages[pkg_idx].manifest;
    if let Some(cargo) = cargo_exe(plan) {
        xqua_os::env_upsert(&mut env, "CARGO", cargo);
    } else {
        xqua_os::env_remove(&mut env, "CARGO");
    }
    pkg_env_for(m, &mut env);
    xqua_os::env_upsert(&mut env, "CARGO_CRATE_NAME", crate_name.to_string());
    if is_integration_test {
        xqua_os::env_upsert(
            &mut env,
            "CARGO_TARGET_TMPDIR",
            plan.target_dir().join("tmp").to_string_lossy().into_owned(),
        );
        insert_bin_exes(plan, m, active_features, &mut env);
    }
    if let Some(run) = own_run
        && let Some(out) = outs.get(run)
    {
        xqua_os::env_upsert(&mut env, "OUT_DIR", out.to_string_lossy().into_owned());
    }
    let own_directives = own_run.and_then(|run| runs.get(run).cloned().flatten());
    if let Some(directives) = &own_directives {
        for (name, value) in &directives.envs {
            xqua_os::env_upsert(&mut env, name, value.clone());
        }
    }
    for (name, value) in &plan.config_env {
        xqua_os::env_upsert(&mut env, name, value.clone());
    }
    if let Some(scratch) = scratch_dir
        && isolation_mode != TestEnvIsolation::Inherit
    {
        set_temp_dir(&mut env, scratch);
    }
    let dylib_var = dylib_path_envvar();
    let mut search = plugin_search_paths(plan, layout, plugins, runs, false);
    if cfg!(windows) {
        if let Some(existing) = xqua_os::env_get(&env, dylib_var)
            && !existing.is_empty()
        {
            search.push(existing.to_string());
        }
        // Append `<toolchain>/bin` after caller `PATH` so Windows test binaries
        // locate toolchain DLLs without shadowing `~/.cargo/bin` rustup proxies.
        if let Some(bin) = toolchain_bin(plan) {
            search.push(bin.to_string_lossy().into_owned());
        }
    } else if plan.ctx.purpose == Purpose::Dev
        && matches!(
            isolation_mode,
            TestEnvIsolation::Fingerprint | TestEnvIsolation::Inherit
        )
        && let Some(caller_ld) = xqua_os::env_get(&plan.caller_env, dylib_var)
        && !caller_ld.is_empty()
    {
        search.push(caller_ld.to_string());
    } else if plan.ctx.purpose == Purpose::Dev
        && isolation_mode == TestEnvIsolation::Strict
        && let Some(allow_ld) = xqua_os::env_get(&env, dylib_var)
        && !allow_ld.is_empty()
    {
        search.push(allow_ld.to_string());
    }
    xqua_os::env_upsert(&mut env, dylib_var, search.join(dylib_path_sep()));
    xqua_os::env_remove(&mut env, IN_ACTION_ENV);
    if let Some(profile) = &plan.test_policy.capability_profile {
        xqua_os::env_upsert(&mut env, "XQUA_CAPABILITY_PROFILE", profile.name.clone());
        if let Some(ms) = profile.virtual_clock_ms {
            xqua_os::env_upsert(&mut env, "XQUA_VIRTUAL_CLOCK_MS", ms.to_string());
        }
        for (k, v) in &profile.env_overrides {
            xqua_os::env_upsert(&mut env, k, v.clone());
        }
    }
    ResolvedTestEnv {
        exec: env,
        env_isolated,
        isolation_mode,
        own_home: None,
    }
}

/// Runtime environment for an ephemeral test binary or `rustdoc --test`.
#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn test_binary_env(
    plan: &EnginePlan,
    layout: &Layout,
    pkg_idx: usize,
    crate_name: &str,
    own_run: Option<usize>,
    plugins: &[usize],
    runs: &[Option<Directives>],
    outs: &[PathBuf],
    active_features: &[String],
    is_integration_test: bool,
) -> BTreeMap<String, String> {
    resolve_test_env(
        plan,
        layout,
        pkg_idx,
        crate_name,
        own_run,
        plugins,
        runs,
        outs,
        active_features,
        is_integration_test,
        None,
    )
    .exec
}

/// Build the `rustdoc --test` invocation and normalized rustdoc flags for one [`DoctestPlan`].
pub(crate) fn rustdoc_invocation_with_env(
    plan: &EnginePlan,
    layout: &Layout,
    dt: &DoctestPlan,
    runs: &[Option<Directives>],
    outs: &[PathBuf],
    scratch_dir: Option<&Path>,
) -> (Invocation, ResolvedTestEnv, Vec<String>) {
    let graph = &plan.graph;
    let pkg = &graph.packages[dt.pkg];
    let m = &pkg.manifest;
    let (lib_src, cwd) = source_and_cwd(plan, dt.lib_unit);
    let mut a: Vec<String> = vec!["rustdoc".into()];
    let mut push = |items: &[&str]| a.extend(items.iter().map(|s| s.to_string()));
    push(&[&format!("--edition={}", dt.edition)]);
    for ty in &dt.crate_types {
        push(&["--crate-type", ty]);
    }
    push(&["--crate-name", &dt.crate_name]);
    push(&["--test", &lib_src]);
    push(&["--test-run-directory", &m.dir.to_string_lossy()]);
    push(&[
        "-L",
        &format!("dependency={}", layout.target_deps.display()),
    ]);
    if layout.host_deps != layout.target_deps {
        push(&["-L", &format!("dependency={}", layout.host_deps.display())]);
    }
    for value in sorted_native_search_paths(layout, &dt.to_link, runs) {
        push(&["-L", &value]);
    }
    if let Some(own_link) = artifacts(graph, layout, dt.lib_unit).link {
        push(&[
            "--extern",
            &format!("{}={}", dt.crate_name, own_link.display()),
        ]);
    }
    if pkg.is_proc_macro() {
        push(&["--extern", "proc_macro"]);
    }
    for dep in &dt.deps {
        let Some(name) = &dep.extern_name else {
            continue;
        };
        // Doctests compile and link binaries, so only `.link` artifacts
        // (`.rlib`/`.so`), never `.rmeta`, may reach `rustdoc --test`.
        if let Some(link) = artifacts(graph, layout, dep.unit).link {
            push(&["--extern", &format!("{name}={}", link.display())]);
        }
    }
    let mut sorted_features = dt.features.clone();
    sorted_features.sort();
    for feature in &dt.features {
        push(&["--cfg", &format!("feature=\"{feature}\"")]);
    }
    push(&["--check-cfg", "cfg(docsrs,test)"]);
    let declared: Vec<String> = declared_features(m)
        .iter()
        .map(|f| format!("\"{f}\""))
        .collect();
    push(&[
        "--check-cfg",
        &format!("cfg(feature, values({}))", declared.join(", ")),
    ]);
    let own_run = graph.own_run(dt.lib_unit);
    let own_directives = own_run.and_then(|run| runs.get(run).cloned().flatten());
    let mut sorted_cfgs = Vec::new();
    let mut sorted_check_cfgs = vec!["cfg(docsrs,test)".to_string()];
    sorted_check_cfgs.push(format!("cfg(feature, values({}))", declared.join(", ")));
    if let Some(directives) = &own_directives {
        for cfg in &directives.cfgs {
            push(&["--cfg", cfg]);
            sorted_cfgs.push(cfg.clone());
        }
        for cfg in &directives.check_cfgs {
            push(&["--check-cfg", cfg]);
            sorted_check_cfgs.push(cfg.clone());
        }
    }
    sorted_cfgs.sort();
    sorted_check_cfgs.sort();
    push(&["-C", "embed-bitcode=no"]);
    if let Some(test_name) = &plan.args.test_name {
        push(&["--test-args", test_name]);
    }
    for arg in &plan.args.test_args {
        push(&["--test-args", arg]);
    }
    let mut key_flags = Vec::new();
    key_flags.push(format!("edition={}", dt.edition));
    for ty in &dt.crate_types {
        key_flags.push(format!("crate-type={ty}"));
    }
    key_flags.push(format!("crate-name={}", dt.crate_name));
    for f in sorted_features {
        key_flags.push(format!("feature={f}"));
    }
    for c in sorted_cfgs {
        key_flags.push(format!("cfg={c}"));
    }
    for cc in sorted_check_cfgs {
        key_flags.push(format!("check-cfg={cc}"));
    }
    key_flags.push("-C embed-bitcode=no".to_string());

    let resolved_env = resolve_test_env(
        plan,
        layout,
        dt.pkg,
        &dt.crate_name,
        own_run,
        &dt.plugins,
        runs,
        outs,
        &dt.features,
        false,
        scratch_dir,
    );
    (
        Invocation {
            program: plan.rustdoc.clone(),
            argv: a,
            cwd,
            env: resolved_env.exec.clone(),
        },
        resolved_env,
        key_flags,
    )
}

/// Build the `rustdoc --test` invocation for one [`DoctestPlan`].
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn rustdoc_invocation(
    plan: &EnginePlan,
    layout: &Layout,
    dt: &DoctestPlan,
    runs: &[Option<Directives>],
    outs: &[PathBuf],
) -> Invocation {
    rustdoc_invocation_with_env(plan, layout, dt, runs, outs, None).0
}

#[cfg(test)]
mod tests {
    use xqua_bridge::{BridgeContext, PlanInputs};
    use xqua_build::RelPath;
    use xqua_eco_rust::{
        build_manifest::{Profiles, RootInfo},
        lock::{CargoLock, LockVersion},
        manifest::Workspace,
        toolchain::{
            CargoVersion, ResolvedToolchain, RustcVersion, ToolchainIdentity, ToolchainSource,
        },
        toolchain_cache::ProbeSource,
    };

    use super::*;
    use crate::{
        parse_engine_argv,
        profile::ProfileName,
        testkit::{self, Kit},
    };

    fn test_plan(kit: &Kit, argv_str: &str, graph: UnitGraph, purpose: Purpose) -> EnginePlan {
        let argv: Vec<String> = argv_str.split_whitespace().map(str::to_string).collect();
        let args = parse_engine_argv(&argv).unwrap().unwrap();
        let identity = ToolchainIdentity::new(
            "x86_64-unknown-linux-gnu",
            "1.97.1",
            "abc",
            Some(&CargoVersion {
                stdout: "cargo 1.97.1".into(),
                stderr: String::new(),
            }),
        );
        let root = kit.root.clone();
        let ctx = BridgeContext {
            root: root.clone(),
            cwd_rel: RelPath::parse(".").unwrap(),
            checkout_id: "0".repeat(32),
            session: None,
            purpose,
        };
        let home_root = root.join(".fake-home");
        let target_dir = xqua_bridge::resolve_target_dir(
            &xqua_os::Host::real(),
            &xqua_bridge::TargetDirRequest {
                cli_target_dir: args.target_dir(),
                env: xqua_bridge::TargetDirEnv::GateEmpty,
                configs: &[],
                caller_cwd: &root,
                workspace_root: &root,
                ctx_root: &root,
                home_root: &home_root,
                default_home: None,
                cargo_home: None,
                policy: xqua_bridge::PathPolicy::for_native(&ctx),
                in_session_or_gate: purpose == Purpose::Gate,
            },
        )
        .expect("test_plan target_dir");
        let containment_root = (purpose == Purpose::Gate).then(|| root.clone());
        let clippy_driver = (args.mode == crate::Mode::Clippy)
            .then(|| PathBuf::from("/toolchain/bin/clippy-driver"));
        let test_policy =
            crate::plan::TestPolicyConfig::resolve(&args, &xqua_home::Config::default(), purpose);
        EnginePlan {
            args,
            manifest_dir: None,
            incremental: crate::incremental::Incremental::Off(crate::OffWhy::Config),
            ctx,
            inputs: PlanInputs {
                workspace_root: root.clone(),
                toolchain_ceiling: root.clone(),
                lock: CargoLock {
                    version: LockVersion::V4,
                    packages: Vec::new(),
                    patch_unused: Vec::new(),
                    metadata: None,
                    header_comments: Vec::new(),
                },
                lock_bytes: Vec::new(),
                workspace: Workspace {
                    root: root.clone(),
                    manifest_path: root.join("Cargo.toml"),
                    members: Vec::new(),
                    workspace_package: BTreeMap::new(),
                    workspace_dependencies: BTreeMap::new(),
                    patches: Vec::new(),
                    warnings: Vec::new(),
                },
                configs: Vec::new(),
                toolchain: ResolvedToolchain {
                    channel: "1.97.1".into(),
                    source: ToolchainSource::Rustup,
                    rustc: PathBuf::from("/toolchain/bin/rustc"),
                    cargo: Some(PathBuf::from("/toolchain/bin/cargo")),
                    version: RustcVersion {
                        release: "1.97.1".into(),
                        commit_hash: "abc".into(),
                        host: "x86_64-unknown-linux-gnu".into(),
                        full: "rustc 1.97.1".into(),
                    },
                    cargo_version: Some("cargo 1.97.1".into()),
                    identity,
                    targets: BTreeSet::new(),
                },
                toolchain_probe: ProbeSource::Probed,
                unpinned: false,
                trees: Vec::new(),
                vendor_id: "0".repeat(32),
                vendor_dir: root.join("vendor"),
                crates: xqua_bridge::CrateSet::new(root.join("vendor"), &[]).expect("names"),
                flags_digest: "0".repeat(64),
            },
            root: RootInfo {
                resolver: Some("2".into()),
                default_members: None,
                profiles: Profiles::default(),
            },
            graph,
            profile: ProfileName::Test,
            target: "x86_64-unknown-linux-gnu".into(),
            explicit_target: false,
            host_cfgs: Vec::new(),
            target_cfgs: Vec::new(),
            sysroot: PathBuf::from("/sysroot"),
            enginekey: "0".repeat(16),
            engine_dir: root.join("engine"),
            config_env: BTreeMap::from([("CFG_ENV".into(), "1".into())]),
            config_term: None,
            default_env: BTreeMap::from([("PATH".into(), "/bin".into())]),
            caller_env: BTreeMap::from([
                ("CALLER_ONLY".into(), "yes".into()),
                (dylib_path_envvar().into(), "/caller/lib".into()),
                (IN_ACTION_ENV.into(), "1".into()),
            ]),
            user_env: BTreeMap::new(),
            rustc_reads: BTreeMap::new(),
            jobs: 1,
            rustdoc: PathBuf::from("/toolchain/bin/rustdoc"),
            rustfmt: Some(PathBuf::from("/toolchain/bin/rustfmt")),
            clippy_driver,
            registry_manifests: None,
            write_plan_cache: false,
            cfgs_digest: String::new(),
            read_patch: xqua_os::ReadPatchMode::Auto,
            target_dir,
            containment_root,
            flags: crate::flags::ResolvedFlags::default(),
            rustc_args_forces_checkout: false,
            test_policy,
            dev_codegen: crate::plan::ResolvedDevCodegen::default(),
            link_splice: crate::plan::ResolvedLinkSplice::default(),
        }
    }

    #[test]
    fn test_rustc_test_flags_and_rustdoc() {
        let mut kit = Kit::new("rustc-args-test");
        kit.pkg(
            "app",
            true,
            "[features]\ndefault = [\"f1\"]\nf1 = []\n\
             [[bin]]\nname = \"my-bin\"\npath = \"src/main.rs\"\nharness = false\n\
             [[test]]\nname = \"it\"\npath = \"tests/it.rs\"\n\
             [[test]]\nname = \"nohar\"\npath = \"tests/nohar.rs\"\nharness = false\n\
             [dependencies]\ndep = { path = \"../dep\" }\n",
            &[
                ("src/lib.rs", ""),
                ("src/main.rs", "fn main() {}\n"),
                ("tests/it.rs", ""),
                ("tests/nohar.rs", "fn main() {}\n"),
                ("build.rs", "fn main() {}\n"),
            ],
        )
        .pkg("dep", false, "", &[])
        .pkg("pm", true, "[lib]\nproc-macro = true\n", &[]);

        // Build/Test graph.
        let argv_str = "xqua test -p app -p pm my_filter -- --nocapture";
        let args = parse_engine_argv(
            &argv_str
                .split_whitespace()
                .map(str::to_string)
                .collect::<Vec<_>>(),
        )
        .unwrap()
        .unwrap();
        let (graph, _) = testkit::graph_args(
            kit.load(),
            &["app", "pm"],
            &Profiles::default(),
            ProfileName::Test,
            &args,
        )
        .unwrap();
        let plan = test_plan(&kit, argv_str, graph, Purpose::Dev);
        let layout = Layout::new(&plan);
        let map = build_map(&plan.graph);
        let n = plan.graph.units.len();
        let mut runs: Vec<Option<Directives>> = vec![None; n];
        let mut outs: Vec<PathBuf> = vec![PathBuf::new(); n];
        let run_idx = (0..n)
            .find(|&u| {
                plan.graph.pkg(u).manifest.name == "app"
                    && plan.graph.units[u].key.target == Target::Run
            })
            .unwrap();
        let mut d = Directives::default();
        d.link_args
            .push((LinkArgTarget::Tests, "-Wl,--test-arg".into()));
        d.link_args
            .push((LinkArgTarget::Bins, "-Wl,--bins-arg".into()));
        d.cfgs.push("script_cfg".into());
        d.envs.push(("SCRIPT_ENV".into(), "from_script".into()));
        runs[run_idx] = Some(d);
        outs[run_idx] = kit.root.join("out_dir");

        // LibTest: --test (no --crate-type), neither LinkArgTarget::Tests nor Bins applied.
        let lib_test = (0..n)
            .find(|&u| {
                plan.graph.pkg(u).manifest.name == "app"
                    && plan.graph.units[u].key.target == Target::LibTest
            })
            .unwrap();
        let inv = compile(&plan, &layout, &map, lib_test, &runs, &outs);
        assert!(inv.argv.contains(&"--test".to_string()));
        assert!(!inv.argv.contains(&"--crate-type".to_string()));
        assert!(!inv.argv.contains(&"link-arg=-Wl,--test-arg".to_string()));
        assert!(!inv.argv.contains(&"link-arg=-Wl,--bins-arg".to_string()));

        // BinTest with harness = false: --cfg test (no --crate-type), CARGO_BIN_NAME,
        // Bins link args only (Cargo applies rustc-link-arg-tests only to Target::Test).
        let bin_test = (0..n)
            .find(|&u| matches!(plan.graph.units[u].key.target, Target::BinTest(0)))
            .unwrap();
        let inv = compile(&plan, &layout, &map, bin_test, &runs, &outs);
        assert!(!inv.argv.contains(&"--test".to_string()));
        assert!(!inv.argv.contains(&"--crate-type".to_string()));
        assert!(inv.argv.windows(2).any(|w| w == ["--cfg", "test"]));
        assert_eq!(
            inv.env.get("CARGO_BIN_NAME").map(String::as_str),
            Some("my-bin")
        );
        assert!(!inv.argv.contains(&"link-arg=-Wl,--test-arg".to_string()));
        assert!(inv.argv.contains(&"link-arg=-Wl,--bins-arg".to_string()));

        // Proc-macro LibTest: --extern proc_macro, no prefer-dynamic.
        let pm_lib_test = (0..n)
            .find(|&u| {
                plan.graph.pkg(u).manifest.name == "pm"
                    && plan.graph.units[u].key.target == Target::LibTest
            })
            .unwrap();
        let inv = compile(&plan, &layout, &map, pm_lib_test, &runs, &outs);
        assert!(inv.argv.windows(2).any(|w| w == ["--extern", "proc_macro"]));
        assert!(!inv.argv.contains(&"prefer-dynamic".to_string()));

        // Target::Test sets CARGO_BIN_EXE_<bin>, CARGO_TARGET_TMPDIR, and LinkArgTarget::Tests.
        let it_unit = (0..n)
            .find(|&u| matches!(plan.graph.units[u].key.target, Target::Test(0)))
            .unwrap();
        let inv = compile(&plan, &layout, &map, it_unit, &runs, &outs);
        assert!(inv.argv.contains(&"link-arg=-Wl,--test-arg".to_string()));
        assert!(!inv.argv.contains(&"link-arg=-Wl,--bins-arg".to_string()));
        assert_eq!(
            inv.env.get("CARGO_BIN_EXE_my-bin").map(String::as_str),
            Some(
                kit.root
                    .join("target")
                    .join("debug")
                    .join("my-bin")
                    .to_string_lossy()
                    .as_ref()
            )
        );
        assert_eq!(
            inv.env.get("CARGO_TARGET_TMPDIR").map(String::as_str),
            Some(
                kit.root
                    .join("target")
                    .join("tmp")
                    .to_string_lossy()
                    .as_ref()
            )
        );

        // script_env includes layout.host_profile_dir in Mode::Test.
        let dylib_var = dylib_path_envvar();
        let sep = dylib_path_sep();
        let senv = script_env(&plan, &layout, run_idx, &runs, &outs[run_idx], 1);
        assert!(
            senv.exec[dylib_var].starts_with(layout.host_profile_dir.to_string_lossy().as_ref())
        );

        // rustdoc_invocation: always uses .link artifacts (never .rmeta), passes --test-args.
        let dt = plan
            .graph
            .doctests
            .iter()
            .find(|d| plan.graph.packages[d.pkg].manifest.name == "app")
            .unwrap();
        let rinv = rustdoc_invocation(&plan, &layout, dt, &runs, &outs);
        assert_eq!(rinv.program, PathBuf::from("/toolchain/bin/rustdoc"));
        assert!(!rinv.argv.iter().any(|a| a.ends_with(".rmeta")));
        assert!(rinv.argv.iter().any(|a| a.ends_with(".rlib")));
        assert!(
            rinv.argv
                .windows(2)
                .any(|w| w == ["--test-args", "my_filter"])
        );
        assert!(
            rinv.argv
                .windows(2)
                .any(|w| w == ["--test-args", "--nocapture"])
        );
        assert!(rinv.argv.windows(2).any(|w| w == ["--cfg", "script_cfg"]));
        assert_eq!(
            rinv.env.get("SCRIPT_ENV").map(String::as_str),
            Some("from_script")
        );
        assert_eq!(rinv.env.get("CFG_ENV").map(String::as_str), Some("1"));
        assert_eq!(rinv.env.get("CALLER_ONLY").map(String::as_str), Some("yes"));
        assert!(!rinv.env.contains_key(IN_ACTION_ENV));
        if cfg!(windows) {
            assert!(
                rinv.env[dylib_var].ends_with(";/caller/lib;/toolchain/bin"),
                "{}",
                rinv.env[dylib_var]
            );
        } else {
            assert!(rinv.env[dylib_var].ends_with(&format!("{sep}/caller/lib")));
        }

        // Gate mode omits caller_env and caller dynamic library search path.
        let mut gate_plan = test_plan(&kit, argv_str, plan.graph, Purpose::Gate);
        let genv = test_binary_env(
            &gate_plan,
            &layout,
            gate_plan.graph.doctests[0].pkg,
            "app",
            Some(run_idx),
            &[],
            &runs,
            &outs,
            &gate_plan.graph.doctests[0].features,
            true,
        );
        let _ = &mut gate_plan;
        assert!(!genv.contains_key("CALLER_ONLY"));
        assert!(!genv[dylib_var].contains("/caller/lib"));
        if cfg!(windows) {
            assert!(
                genv["PATH"].ends_with(";/bin;/toolchain/bin"),
                "{}",
                genv["PATH"]
            );
        } else {
            assert_eq!(genv.get("PATH").map(String::as_str), Some("/bin"));
        }
        assert!(genv.contains_key("CARGO_BIN_EXE_my-bin"));

        // Check mode with --tests still passes CARGO_BIN_EXE_<bin> and CARGO_TARGET_TMPDIR.
        let check_argv_str = "xqua check -p app --tests";
        let check_args = parse_engine_argv(
            &check_argv_str
                .split_whitespace()
                .map(str::to_string)
                .collect::<Vec<_>>(),
        )
        .unwrap()
        .unwrap();
        let (check_graph, _) = testkit::graph_args(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Dev,
            &check_args,
        )
        .unwrap();
        let check_plan = test_plan(&kit, check_argv_str, check_graph, Purpose::Dev);
        let check_layout = Layout::new(&check_plan);
        let check_map = build_map(&check_plan.graph);
        let check_it = (0..check_plan.graph.units.len())
            .find(|&u| matches!(check_plan.graph.units[u].key.target, Target::Test(0)))
            .unwrap();
        let check_outs = vec![PathBuf::new(); check_plan.graph.units.len()];
        let check_inv = compile(
            &check_plan,
            &check_layout,
            &check_map,
            check_it,
            &[],
            &check_outs,
        );
        assert!(check_inv.env.contains_key("CARGO_BIN_EXE_my-bin"));
        assert!(check_inv.env.contains_key("CARGO_TARGET_TMPDIR"));
    }

    fn script_plan(tag: &str) -> (Kit, EnginePlan, usize) {
        let mut kit = Kit::new(tag);
        kit.pkg(
            "app",
            true,
            "[[bin]]\nname = \"app\"\npath = \"src/main.rs\"\n",
            &[
                ("src/lib.rs", ""),
                ("src/main.rs", "fn main() {}\n"),
                ("build.rs", "fn main() {}\n"),
            ],
        );
        let argv = ["xqua", "build"]
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>();
        let argv = parse_engine_argv(&argv).unwrap().unwrap();
        let (graph, _) = testkit::graph_args(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Dev,
            &argv,
        )
        .unwrap();
        let plan = test_plan(&kit, "xqua build", graph, Purpose::Dev);
        let run = (0..plan.graph.units.len())
            .find(|&u| plan.graph.units[u].key.target == Target::Run)
            .unwrap();
        (kit, plan, run)
    }

    #[test]
    fn test_script_env_ld_library_path_mode_invariance() {
        let (_kit, mut plan, run) = script_plan("ld-mode");
        let var = dylib_path_envvar();
        let sep = dylib_path_sep();
        plan.args.mode = crate::Mode::Check;
        let layout = Layout::new(&plan);
        let out = _kit.root.join("out");
        let runs = vec![None; plan.graph.units.len()];
        let check = script_env(&plan, &layout, run, &runs, &out, 1);
        plan.args.mode = crate::Mode::Build;
        let build = script_env(&plan, &layout, run, &runs, &out, 1);
        let tokens = crate::keys::Tokens::new(&[]);
        let profile = format!("{}{sep}", layout.host_profile_dir.display());
        let deps = format!("{}{sep}", layout.host_deps.display());
        assert!(build.exec[var].starts_with(&profile));
        assert!(check.exec[var].starts_with(&deps));
        assert!(!check.exec[var].starts_with(&profile));
        assert_eq!(
            check.keyed_norm(&tokens)[var],
            build.keyed_norm(&tokens)[var]
        );
        assert!(check.keyed_norm(&tokens)[var].starts_with(&deps));
        assert_eq!(check.keyed_dylib_path, build.keyed_dylib_path);
        if cfg!(windows) {
            assert!(check.exec["PATH"].ends_with(";/bin"));
            assert!(build.exec["PATH"].ends_with(";/bin"));
        }
    }

    #[test]
    fn test_script_env_rustfmt_is_the_toolchains_and_keyed_without_a_machine_path() {
        let (kit, mut plan, run) = script_plan("rustfmt-env");
        let layout = Layout::new(&plan);
        let out = kit.root.join("out");
        let runs = vec![None; plan.graph.units.len()];
        let norm = |plan: &EnginePlan, toolchain: &str| {
            script_env(plan, &layout, run, &runs, &out, 1).keyed_norm(&crate::keys::Tokens::new(&[
                (Path::new(toolchain), "<TOOLCHAIN>"),
            ]))
        };

        // The caller's value is neither used nor keyed.
        plan.caller_env
            .insert("RUSTFMT".into(), "/caller/rustfmt".into());
        let env = script_env(&plan, &layout, run, &runs, &out, 1);
        assert_eq!(env.exec["RUSTFMT"], "/toolchain/bin/rustfmt");
        let here = norm(&plan, "/toolchain");
        assert_eq!(here["RUSTFMT"], "<TOOLCHAIN>/bin/rustfmt");

        // The same toolchain installed elsewhere keys the same value.
        plan.rustfmt = Some(PathBuf::from("/other/home/tc/bin/rustfmt"));
        assert_eq!(norm(&plan, "/other/home/tc")["RUSTFMT"], here["RUSTFMT"]);

        // Without the component the name is unset, and installing it later
        // changes the key.
        plan.rustfmt = None;
        assert!(!norm(&plan, "/toolchain").contains_key("RUSTFMT"));

        // An explicit `[env]` entry keeps its precedence.
        plan.config_env
            .insert("RUSTFMT".into(), "/from/config".into());
        assert_eq!(norm(&plan, "/toolchain")["RUSTFMT"], "/from/config");
    }

    #[test]
    fn test_script_env_config_ld_library_path_keyed() {
        let (kit, mut plan, run) = script_plan("ld-config");
        let var = dylib_path_envvar();
        plan.config_env.insert(var.into(), "/from/config".into());
        let layout = Layout::new(&plan);
        let out = kit.root.join("out");
        let runs = vec![None; plan.graph.units.len()];
        let env = script_env(&plan, &layout, run, &runs, &out, 1);
        assert!(env.keyed_dylib_path.is_none());
        assert_eq!(env.exec[var], "/from/config");
        let norm = env.keyed_norm(&crate::keys::Tokens::new(&[]));
        assert_eq!(norm[var], "/from/config");
    }

    #[test]
    fn test_script_env_omits_prefix_map_for_msvc() {
        let (kit, mut plan, run) = script_plan("msvc-cflags");
        let msvc_cfgs = vec![
            Cfg::KeyPair("target_arch".into(), "x86_64".into()),
            Cfg::KeyPair("target_os".into(), "windows".into()),
            Cfg::KeyPair("target_env".into(), "msvc".into()),
        ];
        plan.host_cfgs = msvc_cfgs.clone();
        plan.target_cfgs = msvc_cfgs;
        let layout = Layout::new(&plan);
        let out = kit.root.join("out");
        let runs = vec![None; plan.graph.units.len()];
        let msvc = script_env(&plan, &layout, run, &runs, &out, 1);
        assert!(!msvc.exec.contains_key("CFLAGS"));
        assert!(!msvc.exec.contains_key("CXXFLAGS"));

        let gnu_cfgs = vec![
            Cfg::KeyPair("target_arch".into(), "x86_64".into()),
            Cfg::KeyPair("target_os".into(), "windows".into()),
            Cfg::KeyPair("target_env".into(), "gnu".into()),
        ];
        plan.host_cfgs = gnu_cfgs.clone();
        plan.target_cfgs = gnu_cfgs;
        let gnu_layout = Layout::new(&plan);
        let gnu = script_env(&plan, &gnu_layout, run, &runs, &out, 1);
        assert!(gnu.exec["CFLAGS"].contains("-ffile-prefix-map="));
        assert!(gnu.exec["CXXFLAGS"].contains("-ffile-prefix-map="));
    }

    #[test]
    fn test_clippy_compile_and_script_env() {
        let mut kit = Kit::new("rustc-args-clippy");
        kit.pkg(
            "app",
            true,
            "[lints.clippy]\nall = \"warn\"\n",
            &[("src/lib.rs", ""), ("build.rs", "fn main() {}\n")],
        );
        let argv_str = "xqua clippy -p app -- -D warnings -A clippy::needless_return";
        let argv: Vec<String> = argv_str.split_whitespace().map(str::to_string).collect();
        let args = parse_engine_argv(&argv).unwrap().unwrap();
        let (graph, _) = testkit::graph_args(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Dev,
            &args,
        )
        .unwrap();
        let plan = test_plan(&kit, argv_str, graph, Purpose::Dev);
        let layout = Layout::new(&plan);
        let map = build_map(&plan.graph);
        let n = plan.graph.units.len();
        let runs: Vec<Option<Directives>> = vec![None; n];
        let outs: Vec<PathBuf> = vec![kit.root.join("out"); n];
        let lib = (0..n)
            .find(|&u| plan.graph.units[u].key.target == Target::Lib)
            .unwrap();
        let inv = compile(&plan, &layout, &map, lib, &runs, &outs);
        assert_eq!(inv.program, PathBuf::from("/toolchain/bin/clippy-driver"));
        assert_eq!(inv.argv[0], "clippy-driver");
        assert_eq!(inv.argv[1], "/toolchain/bin/rustc");
        let tail = &inv.argv[inv.argv.len() - 2..];
        assert_eq!(tail, ["--deny=warnings", "--allow=clippy::needless_return"]);
        assert_eq!(
            inv.env.get("RUSTC_WORKSPACE_WRAPPER").map(String::as_str),
            Some("/toolchain/bin/clippy-driver")
        );
        // The BuildScript compile unit in UnitMode::Build still invokes rustc without wrapper.
        let build_bs = (0..n)
            .find(|&u| {
                plan.graph.units[u].key.target == Target::BuildScript
                    && plan.graph.units[u].key.mode == UnitMode::Build
            })
            .unwrap();
        let bs_inv = compile(&plan, &layout, &map, build_bs, &runs, &outs);
        assert_eq!(bs_inv.program, PathBuf::from("/toolchain/bin/rustc"));
        assert_eq!(bs_inv.argv[0], "rustc");
        assert!(!bs_inv.env.contains_key("RUSTC_WORKSPACE_WRAPPER"));
        // script_env omits host_profile_dir in Mode::Clippy, matching Mode::Check.
        let run = (0..n)
            .find(|&u| plan.graph.units[u].key.target == Target::Run)
            .unwrap();
        let senv = script_env(&plan, &layout, run, &runs, &outs[run], 1);
        let var = dylib_path_envvar();
        let sep = dylib_path_sep();
        let profile = format!("{}{sep}", layout.host_profile_dir.display());
        let deps = format!("{}{sep}", layout.host_deps.display());
        assert!(!senv.exec[var].starts_with(&profile));
        assert!(senv.exec[var].starts_with(&deps));
    }

    #[test]
    fn test_cargoless_omits_cargo_env_and_strips_caller_cargo() {
        let (kit, mut plan, run) = script_plan("cargoless-env");
        plan.inputs.toolchain.cargo = None;
        plan.inputs.toolchain.cargo_version = None;
        plan.inputs.toolchain.identity =
            ToolchainIdentity::new("x86_64-unknown-linux-gnu", "1.97.1", "abc", None);
        // Simulate ambient CARGO in both default_env and caller_env to verify removal.
        plan.default_env
            .insert("CARGO".into(), "/ambient/default/cargo".into());
        plan.caller_env
            .insert("CARGO".into(), "/ambient/caller/cargo".into());

        let layout = Layout::new(&plan);
        let map = build_map(&plan.graph);
        let n = plan.graph.units.len();
        let runs: Vec<Option<Directives>> = vec![None; n];
        let outs: Vec<PathBuf> = vec![kit.root.join("out"); n];

        let lib = (0..n)
            .find(|&u| plan.graph.units[u].key.target == Target::Lib)
            .unwrap();
        let comp = compile(&plan, &layout, &map, lib, &runs, &outs);
        assert!(
            !comp.env.contains_key("CARGO"),
            "compile must omit CARGO when toolchain lacks bin/cargo"
        );

        let senv = script_env(&plan, &layout, run, &runs, &outs[run], 1);
        assert!(
            !senv.exec.contains_key("CARGO"),
            "script_env must omit CARGO when toolchain lacks bin/cargo"
        );

        let tenv = test_binary_env(
            &plan,
            &layout,
            plan.graph.units[lib].key.pkg,
            "app",
            Some(run),
            &[],
            &runs,
            &outs,
            &[],
            false,
        );
        assert!(
            !tenv.contains_key("CARGO"),
            "test_binary_env must omit CARGO when toolchain lacks bin/cargo"
        );
    }

    #[test]
    fn test_non_root_multi_crate_type_emits_rust_linkable_only() {
        assert_eq!(
            rust_linkable_crate_type(&["cdylib".into(), "rlib".into()]),
            Some("rlib")
        );
        assert_eq!(
            rust_linkable_crate_type(&["lib".into(), "cdylib".into()]),
            Some("lib")
        );
        assert_eq!(
            rust_linkable_crate_type(&["rlib".into(), "lib".into(), "cdylib".into()]),
            Some("lib")
        );
        assert_eq!(rust_linkable_crate_type(&["cdylib".into()]), None);
        assert_eq!(rust_linkable_crate_type(&[]), None);

        let mut kit = Kit::new("rustc-args-multi-crate-type");
        kit.pkg(
            "app",
            true,
            "[dependencies]\n\
             dep_rlib = { path = \"../dep_rlib\" }\n\
             dep_lib = { path = \"../dep_lib\" }\n\
             dep_both = { path = \"../dep_both\" }\n",
            &[("src/lib.rs", "")],
        )
        .pkg(
            "dep_rlib",
            false,
            "[lib]\ncrate-type = [\"cdylib\", \"rlib\"]\n",
            &[],
        )
        .pkg(
            "dep_lib",
            false,
            "[lib]\ncrate-type = [\"lib\", \"cdylib\"]\n",
            &[],
        )
        .pkg(
            "dep_both",
            false,
            "[lib]\ncrate-type = [\"rlib\", \"lib\", \"cdylib\"]\n",
            &[],
        );

        let argv_str = "xqua build -p app";
        let argv: Vec<String> = argv_str.split_whitespace().map(str::to_string).collect();
        let args = parse_engine_argv(&argv).unwrap().unwrap();
        let (graph, _) = testkit::graph_args(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Dev,
            &args,
        )
        .unwrap();
        let plan = test_plan(&kit, argv_str, graph, Purpose::Dev);
        let layout = Layout::new(&plan);
        let map = build_map(&plan.graph);
        let n = plan.graph.units.len();
        let runs: Vec<Option<Directives>> = vec![None; n];
        let outs: Vec<PathBuf> = vec![kit.root.join("out"); n];

        let crate_type_flags = |pkg_name: &str| -> Vec<String> {
            let unit = (0..n)
                .find(|&u| {
                    plan.graph.pkg(u).manifest.name == pkg_name
                        && plan.graph.units[u].key.target == Target::Lib
                })
                .unwrap();
            assert!(!plan.graph.units[unit].root, "{pkg_name} must be non-root");
            let inv = compile(&plan, &layout, &map, unit, &runs, &outs);
            let mut flags = Vec::new();
            let mut it = inv.argv.iter();
            while let Some(arg) = it.next() {
                if arg == "--crate-type" {
                    flags.push(arg.clone());
                    if let Some(val) = it.next() {
                        flags.push(val.clone());
                    }
                }
            }
            flags
        };

        assert_eq!(crate_type_flags("dep_rlib"), ["--crate-type", "rlib"]);
        assert_eq!(crate_type_flags("dep_lib"), ["--crate-type", "lib"]);
        assert_eq!(crate_type_flags("dep_both"), ["--crate-type", "lib"]);
    }

    #[test]
    fn test_target_artifact_name_matrix() {
        let mk = |arch: &str, os: &str, env: &str| TargetNaming {
            arch: arch.into(),
            os: os.into(),
            env: env.into(),
        };
        let wasm = mk("wasm32", "unknown", "");
        assert_eq!(
            target_artifact_name(&wasm, ArtifactKind::Cdylib, "app"),
            "app.wasm"
        );
        assert_eq!(
            target_artifact_name(&wasm, ArtifactKind::Staticlib, "app"),
            "libapp.a"
        );
        assert_eq!(
            target_artifact_name(&wasm, ArtifactKind::Bin, "app"),
            "app.wasm"
        );

        let linux = mk("x86_64", "linux", "gnu");
        assert_eq!(
            target_artifact_name(&linux, ArtifactKind::Cdylib, "app"),
            "libapp.so"
        );
        assert_eq!(
            target_artifact_name(&linux, ArtifactKind::ProcMacro, "app"),
            "libapp.so"
        );
        assert_eq!(
            target_artifact_name(&linux, ArtifactKind::Staticlib, "app"),
            "libapp.a"
        );
        assert_eq!(
            target_artifact_name(&linux, ArtifactKind::Bin, "app"),
            "app"
        );

        let win_msvc = mk("x86_64", "windows", "msvc");
        assert_eq!(
            target_artifact_name(&win_msvc, ArtifactKind::Cdylib, "app"),
            "app.dll"
        );
        assert_eq!(
            target_artifact_name(&win_msvc, ArtifactKind::ProcMacro, "app"),
            "app.dll"
        );
        assert_eq!(
            target_artifact_name(&win_msvc, ArtifactKind::Staticlib, "app"),
            "app.lib"
        );
        assert_eq!(
            target_artifact_name(&win_msvc, ArtifactKind::Bin, "app"),
            "app.exe"
        );

        let win_gnu = mk("x86_64", "windows", "gnu");
        assert_eq!(
            target_artifact_name(&win_gnu, ArtifactKind::ProcMacro, "app"),
            "app.dll"
        );
        assert_eq!(
            target_artifact_name(&win_gnu, ArtifactKind::Staticlib, "app"),
            "libapp.a"
        );

        let macos = mk("aarch64", "macos", "");
        assert_eq!(
            target_artifact_name(&macos, ArtifactKind::Cdylib, "app"),
            "libapp.dylib"
        );
        assert_eq!(
            target_artifact_name(&macos, ArtifactKind::ProcMacro, "app"),
            "libapp.dylib"
        );
        assert_eq!(
            target_artifact_name(&macos, ArtifactKind::Staticlib, "app"),
            "libapp.a"
        );
        assert_eq!(
            target_artifact_name(&macos, ArtifactKind::Bin, "app"),
            "app"
        );
    }

    #[test]
    fn test_cross_wasm_cdylib_flags_artifacts_and_script_env() {
        let mut kit = Kit::new("cross-wasm-args");
        kit.pkg(
            "web_app",
            true,
            "[lib]\ncrate-type = [\"cdylib\"]\n\
             [dependencies]\npm = { path = \"../pm\" }\nhelper = { path = \"../helper\" }\n",
            &[("src/lib.rs", ""), ("build.rs", "fn main() {}\n")],
        )
        .pkg("helper", false, "", &[("src/lib.rs", "")])
        .pkg(
            "pm",
            false,
            "[lib]\nproc-macro = true\n",
            &[("src/lib.rs", "")],
        );

        let mut profiles = Profiles::default();
        profiles.custom.insert(
            "web".into(),
            xqua_eco_rust::build_manifest::ProfileToml {
                inherits: Some("release".into()),
                opt_level: Some("z".into()),
                panic: Some("abort".into()),
                ..Default::default()
            },
        );
        let argv_str = "xqua build -p web_app --profile web --target wasm32-unknown-unknown";
        let argv: Vec<String> = argv_str.split_whitespace().map(str::to_string).collect();
        let args = parse_engine_argv(&argv).unwrap().unwrap();
        let (graph, _) = testkit::graph_args(
            kit.load(),
            &["web_app"],
            &profiles,
            ProfileName::Custom("web".into()),
            &args,
        )
        .unwrap();
        let mut plan = test_plan(&kit, argv_str, graph, Purpose::Dev);
        plan.profile = ProfileName::Custom("web".into());
        plan.target = "wasm32-unknown-unknown".into();
        plan.explicit_target = true;
        plan.host_cfgs = vec![
            Cfg::KeyPair("target_arch".into(), "x86_64".into()),
            Cfg::KeyPair("target_os".into(), "linux".into()),
            Cfg::KeyPair("target_env".into(), "gnu".into()),
        ];
        plan.target_cfgs = vec![
            Cfg::KeyPair("target_arch".into(), "wasm32".into()),
            Cfg::KeyPair("target_os".into(), "unknown".into()),
            Cfg::KeyPair("target_env".into(), String::new()),
        ];
        let layout = Layout::new(&plan);
        let map = build_map(&plan.graph);
        let n = plan.graph.units.len();
        let mut runs: Vec<Option<Directives>> = vec![None; n];
        let outs: Vec<PathBuf> = vec![kit.root.join("out"); n];
        let run_idx = (0..n)
            .find(|&u| plan.graph.units[u].key.target == Target::Run)
            .unwrap();
        let mut d = Directives::default();
        d.link_args
            .push((LinkArgTarget::Cdylib, "--export-dynamic".into()));
        runs[run_idx] = Some(d);

        let web = (0..n)
            .find(|&u| {
                plan.graph.pkg(u).manifest.name == "web_app"
                    && plan.graph.units[u].key.target == Target::Lib
            })
            .unwrap();
        let helper = (0..n)
            .find(|&u| {
                plan.graph.pkg(u).manifest.name == "helper"
                    && plan.graph.units[u].key.target == Target::Lib
            })
            .unwrap();
        let pm = (0..n)
            .find(|&u| {
                plan.graph.pkg(u).manifest.name == "pm"
                    && plan.graph.units[u].key.target == Target::Lib
            })
            .unwrap();
        let bs = (0..n)
            .find(|&u| plan.graph.units[u].key.target == Target::BuildScript)
            .unwrap();

        // Artifacts & linking invariants for pure root cdylib on wasm32.
        assert!(links(&plan.graph, web));
        assert!(!links(&plan.graph, helper));
        assert!(!uses_rmeta(&plan.graph, web, helper));
        let web_art = artifacts(&plan.graph, &layout, web);
        assert!(web_art.rmeta.is_none());
        assert!(web_art.link.is_none());
        assert!(web_art.staticlib.is_none());
        assert!(
            web_art
                .cdylib
                .as_ref()
                .unwrap()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with(".wasm")
        );
        // Host build script keeps Linux host binary naming (no .wasm suffix).
        let bs_art = artifacts(&plan.graph, &layout, bs);
        assert!(
            !bs_art
                .link
                .as_ref()
                .unwrap()
                .to_string_lossy()
                .ends_with(".wasm")
        );

        // Target unit passes --target, dual -L dependency, -C panic=abort, and Cdylib link arg.
        let web_inv = compile(&plan, &layout, &map, web, &runs, &outs);
        assert!(
            web_inv
                .argv
                .windows(2)
                .any(|w| w == ["--target", "wasm32-unknown-unknown"])
        );
        assert!(
            web_inv
                .argv
                .contains(&format!("dependency={}", layout.target_deps.display()))
        );
        assert!(
            web_inv
                .argv
                .contains(&format!("dependency={}", layout.host_deps.display()))
        );
        assert!(web_inv.argv.contains(&"panic=abort".to_string()));
        assert!(
            web_inv
                .argv
                .contains(&"link-arg=--export-dynamic".to_string())
        );

        // Host proc-macro and build script omit --target and omit -C panic=abort.
        for host_unit in [pm, bs] {
            let inv = compile(&plan, &layout, &map, host_unit, &runs, &outs);
            assert!(!inv.argv.contains(&"--target".to_string()));
            assert!(!inv.argv.contains(&"panic=abort".to_string()));
        }

        // script_env carries HOST=linux, TARGET=wasm32, PROFILE=release, CARGO_CFG_TARGET_ARCH=wasm32,
        // and host dynamic library search path.
        let senv = script_env(&plan, &layout, run_idx, &runs, &outs[run_idx], 1);
        let dylib_var = dylib_path_envvar();
        assert_eq!(senv.exec["HOST"], HOST_TRIPLE);
        assert_eq!(senv.exec["TARGET"], "wasm32-unknown-unknown");
        assert_eq!(senv.exec["PROFILE"], "release");
        assert_eq!(senv.exec["CARGO_CFG_TARGET_ARCH"], "wasm32");
        assert!(senv.exec[dylib_var].contains(HOST_TRIPLE));
        assert!(!senv.exec[dylib_var].contains("wasm32-unknown-unknown"));

        // Windows host naming gives build script .exe and proc-macro .dll.
        let mut win_layout = layout.clone();
        win_layout.host_naming = TargetNaming {
            arch: "x86_64".into(),
            os: "windows".into(),
            env: "msvc".into(),
        };
        assert!(
            artifacts(&plan.graph, &win_layout, bs)
                .link
                .unwrap()
                .to_string_lossy()
                .ends_with(".exe")
        );
        let pm_name = artifacts(&plan.graph, &win_layout, pm)
            .link
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(pm_name.ends_with(".dll") && !pm_name.starts_with("lib"));
        let expected_script_bin = format!("build-script-build{}", std::env::consts::EXE_SUFFIX);
        assert_eq!(
            script_bin(&plan.graph, &win_layout, bs)
                .file_name()
                .unwrap()
                .to_string_lossy(),
            expected_script_bin
        );
        let msvc_inv = compile(&plan, &win_layout, &map, bs, &runs, &outs);
        let pdb_arg = msvc_inv
            .argv
            .iter()
            .find(|arg| arg.starts_with("link-arg=/PDB:"))
            .expect("MSVC build script passes a unique /PDB");
        assert!(
            pdb_arg.ends_with(".pdb"),
            "pdb arg must name the hashed stem: {pdb_arg}"
        );
        assert!(
            pdb_arg.contains(&format!("-{}", plan.graph.units[bs].extra)),
            "pdb path must include the unit extra so parallel links do not share it: {pdb_arg}"
        );
        let mut gnu_layout = layout.clone();
        gnu_layout.host_naming = TargetNaming {
            arch: "x86_64".into(),
            os: "windows".into(),
            env: "gnu".into(),
        };
        let gnu_inv = compile(&plan, &gnu_layout, &map, bs, &runs, &outs);
        assert!(
            gnu_inv.argv.iter().all(|arg| !arg.contains("/PDB:")),
            "windows-gnu must not receive an MSVC /PDB flag"
        );
    }

    #[test]
    fn test_implicit_optional_dep_emits_cfg_feature_and_script_env() {
        let mut kit = Kit::new("implicit-opt-rustc-args");
        kit.pkg_edition(
            "app",
            "2024",
            true,
            "[features]\n\
             via-dep = [\"dep:hidden\"]\n\
             [dependencies]\n\
             allocator-api2 = { path = \"../allocator-api2\", optional = true }\n\
             hidden = { path = \"../hidden\", optional = true }\n",
            &[("src/lib.rs", ""), ("build.rs", "fn main() {}\n")],
        )
        .pkg_edition("allocator-api2", "2024", false, "", &[])
        .pkg_edition("hidden", "2024", false, "", &[]);

        let argv_str = "xqua check -p app --features allocator-api2,via-dep";
        let argv: Vec<String> = argv_str.split_whitespace().map(str::to_string).collect();
        let args = parse_engine_argv(&argv).unwrap().unwrap();
        let pkgs = kit.load();
        let app_idx = testkit::find(&pkgs, "app");
        let requests = vec![(
            app_idx,
            crate::features::Request {
                features: vec![
                    crate::features::parse_feature("allocator-api2"),
                    crate::features::parse_feature("via-dep"),
                ],
                default: true,
                all: false,
            },
        )];
        let fmap = crate::features::resolve(&pkgs, &requests, false).unwrap();
        let graph = crate::graph::build(
            pkgs,
            &crate::graph::BuildInputs {
                features: &fmap,
                profiles: &Profiles::default(),
                profile: ProfileName::Dev,
                mode: args.mode,
                args: &args,
                toolchain_id: testkit::TOOLCHAIN,
                target: HOST_TRIPLE,
                explicit_target: false,
                selected: &[app_idx],
            },
        )
        .unwrap();
        let plan = test_plan(&kit, argv_str, graph, Purpose::Dev);
        let layout = Layout::new(&plan);
        let map = build_map(&plan.graph);
        let n = plan.graph.units.len();
        let runs: Vec<Option<Directives>> = vec![None; n];
        let outs: Vec<PathBuf> = vec![kit.root.join("out"); n];
        let lib = (0..n)
            .find(|&u| {
                plan.graph.pkg(u).manifest.name == "app"
                    && plan.graph.units[u].key.target == Target::Lib
            })
            .unwrap();
        let run = (0..n)
            .find(|&u| {
                plan.graph.pkg(u).manifest.name == "app"
                    && plan.graph.units[u].key.target == Target::Run
            })
            .unwrap();

        let inv = compile(&plan, &layout, &map, lib, &runs, &outs);
        assert!(
            inv.argv
                .windows(2)
                .any(|w| w == ["--cfg", "feature=\"allocator-api2\""])
        );
        assert!(
            inv.argv
                .windows(2)
                .any(|w| w == ["--cfg", "feature=\"via-dep\""])
        );
        assert!(
            !inv.argv
                .windows(2)
                .any(|w| w == ["--cfg", "feature=\"hidden\""])
        );
        assert!(inv.argv.windows(2).any(|w| w
            == [
                "--check-cfg",
                "cfg(feature, values(\"allocator-api2\", \"via-dep\"))"
            ]));

        let senv = script_env(&plan, &layout, run, &runs, &outs[run], 1);
        assert_eq!(
            senv.exec
                .get("CARGO_FEATURE_ALLOCATOR_API2")
                .map(String::as_str),
            Some("1")
        );
        assert!(!senv.exec.contains_key("CARGO_FEATURE_HIDDEN"));
        assert_eq!(
            senv.exec.get("CARGO_CFG_FEATURE").map(String::as_str),
            Some("allocator-api2,via-dep")
        );
    }

    #[test]
    fn test_mixed_cdylib_rlib_artifacts_and_uses_rmeta() {
        let mut kit = Kit::new("mixed-cdylib-rlib-art");
        kit.pkg(
            "mix",
            true,
            "[lib]\ncrate-type = [\"cdylib\", \"rlib\"]\n[dependencies]\ndep = { path = \"../dep\" }\n",
            &[("src/lib.rs", "")],
        )
        .pkg("dep", false, "", &[("src/lib.rs", "")]);

        let (graph, _, _) = testkit::graph_argv(
            kit.load(),
            &["mix"],
            &Profiles::default(),
            ProfileName::Dev,
            &["xqua", "build", "-p", "mix"],
        )
        .unwrap();
        let plan = test_plan(&kit, "xqua build -p mix", graph, Purpose::Dev);
        let layout = Layout::new(&plan);
        let mix = (0..plan.graph.units.len())
            .find(|&u| plan.graph.pkg(u).manifest.name == "mix")
            .unwrap();
        let dep = (0..plan.graph.units.len())
            .find(|&u| plan.graph.pkg(u).manifest.name == "dep")
            .unwrap();

        let mix_art = artifacts(&plan.graph, &layout, mix);
        assert!(mix_art.rmeta.is_none(), "mixed root must not claim rmeta");
        assert!(mix_art.link.is_some(), "mixed root must produce .rlib");
        assert!(mix_art.cdylib.is_some(), "mixed root must produce cdylib");
        assert!(!uses_rmeta(&plan.graph, mix, dep));
        assert!(!uses_rmeta(&plan.graph, dep, mix));

        let dep_art = artifacts(&plan.graph, &layout, dep);
        assert!(dep_art.rmeta.is_some(), "pure rlib dep produces rmeta");
    }

    #[test]
    fn test_compile_linker_extra_args_and_rustflags_ordering() {
        let mut kit = Kit::new("rustc-order");
        kit.pkg(
            "libpkg",
            true,
            "[lib]\ncrate-type = [\"rlib\"]\n[dependencies]\ndep = { path = \"../dep\" }\n",
            &[("src/lib.rs", "")],
        )
        .pkg("dep", false, "", &[("src/lib.rs", "")]);

        let argv_vec = [
            "xqua",
            "rustc",
            "-p",
            "libpkg",
            "--crate-type",
            "staticlib",
            "--",
            "--cfg",
            "extra_flag",
        ];
        let mut profiles = Profiles::default();
        profiles.release.lto = Some(xqua_eco_rust::build_manifest::Lto::Thin);
        let (graph, _, _) = testkit::graph_argv(
            kit.load(),
            &["libpkg"],
            &profiles,
            ProfileName::Release,
            &argv_vec,
        )
        .unwrap();
        let mut plan = test_plan(
            &kit,
            "xqua rustc -p libpkg --crate-type staticlib -- --cfg extra_flag",
            graph,
            Purpose::Dev,
        );
        plan.flags.host_linker = Some(crate::flags::ResolvedLinker {
            arg: "/opt/custom/ld".into(),
            base: kit.root.clone(),
        });
        plan.flags.target_linker = plan.flags.host_linker.clone();
        plan.flags.host_rustflags = vec!["--cfg".into(), "from_rustflags".into()];
        plan.flags.target_rustflags = plan.flags.host_rustflags.clone();
        let layout = Layout::new(&plan);
        let map = build_map(&plan.graph);
        let n = plan.graph.units.len();
        let runs: Vec<Option<Directives>> = vec![None; n];
        let outs: Vec<PathBuf> = vec![kit.root.join("out"); n];
        let root = (0..n)
            .find(|&u| plan.graph.pkg(u).manifest.name == "libpkg")
            .unwrap();
        let dep = (0..n)
            .find(|&u| plan.graph.pkg(u).manifest.name == "dep")
            .unwrap();

        let inv = compile(&plan, &layout, &map, root, &runs, &outs);
        assert!(
            inv.argv
                .windows(2)
                .any(|w| w == ["--crate-type", "staticlib"])
        );
        assert!(!inv.argv.windows(2).any(|w| w == ["--crate-type", "rlib"]));
        assert!(inv.argv.windows(2).any(|w| w == ["-C", "lto=thin"]));

        let linker_pos = inv
            .argv
            .windows(2)
            .position(|w| w == ["-C", "linker=/opt/custom/ld"])
            .expect("linker flag");
        let extra_pos = inv
            .argv
            .windows(2)
            .position(|w| w == ["--cfg", "extra_flag"])
            .expect("extra_rustc_args flag");
        let rustflags_pos = inv
            .argv
            .windows(2)
            .position(|w| w == ["--cfg", "from_rustflags"])
            .expect("rustflags flag");
        assert!(
            linker_pos < extra_pos,
            "linker must precede extra_rustc_args"
        );
        assert!(
            extra_pos < rustflags_pos,
            "extra_rustc_args must precede rustflags (R5)"
        );

        let dep_inv = compile(&plan, &layout, &map, dep, &runs, &outs);
        assert!(!dep_inv.argv.iter().any(|a| a == "extra_flag"));
        assert!(
            dep_inv
                .argv
                .windows(2)
                .any(|w| w == ["--crate-type", "lib"])
        );
    }

    #[test]
    fn test_script_env_rustflags_cross_env_and_cflags_append() {
        let (kit, mut plan, run) = script_plan("script-cross-env");
        plan.flags.host_rustflags = vec!["--cfg".into(), "wasm_custom".into()];
        plan.flags.target_rustflags = plan.flags.host_rustflags.clone();
        plan.flags
            .cross_script_env
            .insert("CC_x86_64_unknown_linux_gnu".into(), "/ndk/clang".into());
        plan.flags
            .cross_script_env
            .insert("CFLAGS".into(), "-O2 -DUSER_FLAG".into());
        plan.flags
            .cross_script_env
            .insert("SHARED_VAR".into(), "from_cross".into());
        plan.config_env
            .insert("SHARED_VAR".into(), "from_config".into());
        plan.host_cfgs = vec![
            Cfg::KeyPair("target_arch".into(), "x86_64".into()),
            Cfg::KeyPair("target_os".into(), "linux".into()),
            Cfg::KeyPair("target_env".into(), "gnu".into()),
        ];
        plan.target_cfgs = plan.host_cfgs.clone();

        let layout = Layout::new(&plan);
        let out = kit.root.join("out");
        let runs = vec![None; plan.graph.units.len()];
        let senv = script_env(&plan, &layout, run, &runs, &out, 1);
        assert_eq!(
            senv.exec.get("CARGO_ENCODED_RUSTFLAGS").map(String::as_str),
            Some("--cfg\x1fwasm_custom")
        );
        assert_eq!(
            senv.exec
                .get("CC_x86_64_unknown_linux_gnu")
                .map(String::as_str),
            Some("/ndk/clang")
        );
        assert_eq!(
            senv.exec.get("SHARED_VAR").map(String::as_str),
            Some("from_config"),
            "config_env must override cross_script_env"
        );
        let cflags = senv.exec.get("CFLAGS").expect("CFLAGS");
        assert!(cflags.starts_with("-O2 -DUSER_FLAG -ffile-prefix-map="));
        let cxxflags = senv.exec.get("CXXFLAGS").expect("CXXFLAGS");
        assert!(cxxflags.starts_with("-ffile-prefix-map="));
    }

    #[test]
    fn test_resolve_test_env_isolation_modes() {
        let mut kit = Kit::new("resolve-test-env");
        kit.pkg("app", true, "", &[("src/lib.rs", "")]);
        let args_parsed =
            parse_engine_argv(&["xqua".into(), "test".into(), "-p".into(), "app".into()])
                .unwrap()
                .unwrap();
        let (graph, _) = testkit::graph_args(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Test,
            &args_parsed,
        )
        .unwrap();
        let scratch = kit.root.join("scratch/tmp");

        // 1. Purpose::Gate forces strict isolation: zero caller_env, TMPDIR=scratch, no XQUA_IN_ACTION.
        let mut gate_plan = test_plan(&kit, "xqua test -p app", graph, Purpose::Gate);
        gate_plan
            .caller_env
            .insert("AMBIENT_SECRET".into(), "leaked".into());
        gate_plan
            .caller_env
            .insert(IN_ACTION_ENV.into(), "1".into());
        gate_plan.test_policy.config.env_allowlist = vec!["AMBIENT_SECRET".into()];
        let layout = Layout::new(&gate_plan);
        let runs = vec![None; gate_plan.graph.units.len()];
        let outs = vec![PathBuf::new(); gate_plan.graph.units.len()];
        let genv = resolve_test_env(
            &gate_plan,
            &layout,
            0,
            "app",
            None,
            &[],
            &runs,
            &outs,
            &[],
            false,
            Some(&scratch),
        );
        assert!(genv.env_isolated);
        assert_eq!(genv.isolation_mode, TestEnvIsolation::Strict);
        assert_eq!(xqua_os::env_get(&genv.exec, "AMBIENT_SECRET"), None);
        assert_eq!(xqua_os::env_get(&genv.exec, IN_ACTION_ENV), None);
        if !cfg!(windows) {
            assert_eq!(
                xqua_os::env_get(&genv.exec, "TMPDIR"),
                Some(scratch.to_string_lossy().as_ref())
            );
        }

        // 2. Purpose::Dev Strict forwards allowlist + safe Rust vars, strips unlisted + reserved.
        let (graph2, _) = testkit::graph_args(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Test,
            &args_parsed,
        )
        .unwrap();
        let mut strict_plan = test_plan(&kit, "xqua test -p app", graph2, Purpose::Dev);
        strict_plan.test_policy.config.env_isolation = TestEnvIsolation::Strict;
        strict_plan.test_policy.config.env_allowlist = vec![
            "ALLOWED_VAR".into(),
            "LD_PRELOAD".into(),
            IN_ACTION_ENV.into(),
        ];
        strict_plan
            .caller_env
            .insert("ALLOWED_VAR".into(), "ok".into());
        strict_plan
            .caller_env
            .insert("RUST_BACKTRACE".into(), "1".into());
        strict_plan
            .caller_env
            .insert("UNLISTED_VAR".into(), "no".into());
        strict_plan
            .caller_env
            .insert("LD_PRELOAD".into(), "/bad.so".into());
        let senv = resolve_test_env(
            &strict_plan,
            &layout,
            0,
            "app",
            None,
            &[],
            &runs,
            &outs,
            &[],
            false,
            Some(&scratch),
        );
        assert!(senv.env_isolated);
        assert_eq!(xqua_os::env_get(&senv.exec, "ALLOWED_VAR"), Some("ok"));
        assert_eq!(xqua_os::env_get(&senv.exec, "RUST_BACKTRACE"), Some("1"));
        assert_eq!(xqua_os::env_get(&senv.exec, "UNLISTED_VAR"), None);
        assert_eq!(xqua_os::env_get(&senv.exec, "LD_PRELOAD"), None);
        assert_eq!(xqua_os::env_get(&senv.exec, IN_ACTION_ENV), None);

        // 3. Purpose::Dev Inherit marks env_isolated = false, never injects XQUA_IN_ACTION.
        let (graph3, _) = testkit::graph_args(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Test,
            &args_parsed,
        )
        .unwrap();
        let mut inh_plan = test_plan(&kit, "xqua test -p app", graph3, Purpose::Dev);
        inh_plan.test_policy.config.env_isolation = TestEnvIsolation::Inherit;
        inh_plan
            .caller_env
            .insert("CUSTOM_RAW".into(), "raw".into());
        let ienv = resolve_test_env(
            &inh_plan,
            &layout,
            0,
            "app",
            None,
            &[],
            &runs,
            &outs,
            &[],
            false,
            Some(&scratch),
        );
        assert!(!ienv.env_isolated);
        assert_eq!(xqua_os::env_get(&ienv.exec, "CUSTOM_RAW"), Some("raw"));
        assert_eq!(xqua_os::env_get(&ienv.exec, IN_ACTION_ENV), None);
    }

    #[test]
    fn macos_emits_split_debuginfo_unpacked_when_debuginfo_on_and_not_overridden() {
        let mut kit = Kit::new("rustc-args-split-dbg");
        kit.pkg(
            "app",
            true,
            "",
            &[("src/lib.rs", "pub fn f() -> u32 { 1 }\n")],
        );
        let args_parsed =
            parse_engine_argv(&["xqua".into(), "check".into(), "-p".into(), "app".into()])
                .unwrap()
                .unwrap();
        let (graph, _) = testkit::graph_args(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Dev,
            &args_parsed,
        )
        .unwrap();
        let mut plan = test_plan(&kit, "xqua check -p app", graph, Purpose::Dev);
        let macos = vec![Cfg::KeyPair("target_os".into(), "macos".into())];
        plan.host_cfgs = macos.clone();
        plan.target_cfgs = macos;

        let layout = Layout::with_jobserver(&plan, String::new());
        let map = build_map(&plan.graph);
        let inv = compile(&plan, &layout, &map, 0, &[], &[]);
        assert!(
            inv.argv
                .windows(2)
                .any(|w| w == ["-C", "split-debuginfo=unpacked"])
        );

        // Overridden by rustflags -> not duplicated.
        plan.flags.host_rustflags = vec!["-C".into(), "split-debuginfo=packed".into()];
        plan.flags.target_rustflags = vec!["-C".into(), "split-debuginfo=packed".into()];
        let inv_over = compile(&plan, &layout, &map, 0, &[], &[]);
        assert!(
            !inv_over
                .argv
                .windows(2)
                .any(|w| w == ["-C", "split-debuginfo=unpacked"])
        );

        // Linux -> not emitted.
        let linux = vec![Cfg::KeyPair("target_os".into(), "linux".into())];
        plan.host_cfgs = linux.clone();
        plan.target_cfgs = linux;
        plan.flags.host_rustflags.clear();
        plan.flags.target_rustflags.clear();
        let linux_layout = Layout::with_jobserver(&plan, String::new());
        let inv_linux = compile(&plan, &linux_layout, &map, 0, &[], &[]);
        assert!(
            !inv_linux
                .argv
                .windows(2)
                .any(|w| w == ["-C", "split-debuginfo=unpacked"])
        );
    }

    #[test]
    fn test_uses_cranelift_and_script_cc_overlay() {
        let mut kit = testkit::Kit::new("rustc-cranelift");
        kit.pkg(
            "app",
            true,
            "",
            &[("src/lib.rs", "pub fn f() -> i32 { 1 }\n")],
        );
        let args_parsed =
            crate::parse_engine_argv(&["xqua".into(), "build".into(), "-p".into(), "app".into()])
                .unwrap()
                .unwrap();
        let (graph, _) = testkit::graph_args(
            kit.load(),
            &["app"],
            &Profiles::default(),
            ProfileName::Dev,
            &args_parsed,
        )
        .unwrap();
        let mut plan = test_plan(&kit, "xqua build -p app", graph, Purpose::Dev);
        plan.dev_codegen = crate::plan::ResolvedDevCodegen {
            requested: xqua_home::DevCodegen::Cranelift,
            active: xqua_home::DevCodegen::Cranelift,
            why_llvm: None,
            backend_digest: Some("deadbeef".into()),
        };
        plan.host_cfgs = vec![Cfg::KeyPair("target_arch".into(), "x86_64".into())];
        plan.target_cfgs = plan.host_cfgs.clone();
        assert!(uses_cranelift(&plan, 0));

        let layout = Layout::with_jobserver(&plan, String::new());
        let map = build_map(&plan.graph);
        let inv = compile(&plan, &layout, &map, 0, &[], &[]);
        assert!(
            inv.argv
                .windows(2)
                .any(|w| w == ["-Z", "codegen-backend=cranelift"]),
            "{:?}",
            inv.argv
        );

        // wasm32 is excluded from Cranelift.
        plan.host_cfgs = vec![Cfg::KeyPair("target_arch".into(), "wasm32".into())];
        plan.target_cfgs = plan.host_cfgs.clone();
        assert!(!uses_cranelift(&plan, 0));

        // ScriptCcOverlay respects user CC and normalizes keyed_norm.
        let mut se = ScriptEnv {
            exec: BTreeMap::new(),
            keyed_dylib_path: None,
            keyed_cc: Vec::new(),
        };
        let overlay = ScriptCcOverlay {
            xqua_cc_bin: Some(PathBuf::from("/eng/cc-bin/xqua-cc")),
            xqua_cxx_bin: Some(PathBuf::from("/eng/cc-bin/xqua-c++")),
            real_cc: Some(PathBuf::from("/usr/bin/cc")),
            real_cc_digest: Some("abc123".into()),
            real_cxx: None,
            real_cxx_digest: None,
            macos_sdk_root: None,
            skip_probe_dsym: false,
        };
        apply_script_cc_overlay(
            &mut se,
            &overlay,
            "x86_64-unknown-linux-gnu",
            Some(Path::new("/eng/cc-cache/app")),
        );
        assert_eq!(
            se.exec.get("CC").map(String::as_str),
            Some("/eng/cc-bin/xqua-cc")
        );
        assert_eq!(
            se.exec.get("XQUA_CC_CACHE_DIR").map(String::as_str),
            Some("/eng/cc-cache/app")
        );
        let tokens = crate::keys::Tokens::new(&[]);
        let norm = se.keyed_norm(&tokens);
        assert_eq!(norm.get("CC").map(String::as_str), Some("xqua-cc:abc123"));
        assert!(!norm.contains_key("XQUA_CC_CACHE_DIR"));
        assert!(!norm.contains_key("XQUA_CC_REAL_CC"));
    }
}
