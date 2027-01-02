//! Planning in two steps. [`plan`] holds no lock: the bridge planning inputs, the
//! rustflags, linker, and config refusals, the root profiles, the enginekey.
//! [`resolve`] runs in `prepare` once the vendor dir is verified and held
//! (rank 21) and the engine dir is ours (rank 26): registry manifests are read
//! only from a verified vendor dir, then every package refusal, selection,
//! the feature maps, and the unit graph. Both steps finish before any compile.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::Arc,
};

use xqua_bridge::{
    BridgeContext, CargoHome, ConfigFile, PathPolicy, PlanInputs, PlanOptions, Purpose,
    ResolvedTargetDir, TargetDirEnv, TargetDirRequest, TargetDirSource, WithheldTargetDir,
    resolve_target_dir,
};
use xqua_build::{Budget, IN_ACTION_ENV, default_env};
use xqua_cas::{
    Cas,
    hash::{hash, hex_encode, hex_trunc},
};
use xqua_eco_rust::{
    HOST_TRIPLE, LockSource,
    build_manifest::{self, BuildDepKind, BuildManifest, FeatureValue},
    cfg::{Cfg, Platform, parse_cfg_list},
    manifest::Member,
};
use xqua_home::{Config, DevCodegen, Home};
use xqua_os::{Error, HeldDir, Host, ReadPatchMode, Result, replace_unsynced};

use crate::{
    AffectedTarget, AffectedTargetKind, EngineArgs, GateTestCacheMode,
    features::{self, Request},
    flags,
    graph::{self, BuildInputs, Package, RegistryPkg, UnitGraph},
    incremental::{self, Incremental},
    keys,
    profile::ProfileName,
    rustc_args,
};

/// Runtime capability profile passed from workspace/CLI `[capabilities]` into the engine.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RuntimeCapabilityProfile {
    pub name: String,
    pub allow_fs: bool,
    pub allow_net: bool,
    pub allow_clock: bool,
    pub allow_env: bool,
    pub allow_process: bool,
    pub virtual_clock_ms: Option<u64>,
    pub env_overrides: BTreeMap<String, String>,
}

/// Runtime capability enforcement summary recorded on [`crate::TestSummary`].
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CapabilityRuntimeSummary {
    pub profile: String,
    pub enforced_fs_ro: bool,
    pub enforced_net_closed: bool,
    pub enforced_env_strict: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_clock_ms: Option<u64>,
    pub enforcement: String,
}

fn tighten_test_sandbox(sandbox: &mut Option<xqua_home::TestSandboxMode>) {
    match sandbox {
        None | Some(xqua_home::TestSandboxMode::Off) | Some(xqua_home::TestSandboxMode::Trace) => {
            *sandbox = Some(xqua_home::TestSandboxMode::Auto);
        }
        Some(xqua_home::TestSandboxMode::Auto) | Some(xqua_home::TestSandboxMode::Require) => {}
    }
}

pub(crate) fn apply_capability_profile_to_polyglot(
    profile: Option<&RuntimeCapabilityProfile>,
    policy: &mut xqua_os::SandboxPolicy,
    worktree: &Path,
    env: &mut BTreeMap<String, String>,
) {
    let Some(profile) = profile else {
        return;
    };
    if !profile.allow_net {
        policy.network = false;
        if policy.mode == xqua_os::SandboxMode::Off {
            policy.mode = xqua_os::SandboxMode::Auto;
        }
    }
    if !profile.allow_fs {
        policy.rw_paths.retain(|p| p != worktree);
        if !policy.ro_paths.iter().any(|p| p == worktree) {
            policy.ro_paths.push(worktree.to_path_buf());
        }
        if policy.mode == xqua_os::SandboxMode::Off {
            policy.mode = xqua_os::SandboxMode::Auto;
        }
    }
    if !profile.allow_process && policy.mode == xqua_os::SandboxMode::Off {
        policy.mode = xqua_os::SandboxMode::Auto;
    }
    xqua_os::env_upsert(env, "XQUA_CAPABILITY_PROFILE", profile.name.clone());
    if let Some(ms) = profile.virtual_clock_ms {
        xqua_os::env_upsert(env, "XQUA_VIRTUAL_CLOCK_MS", ms.to_string());
    }
    for (k, v) in &profile.env_overrides {
        xqua_os::env_upsert(env, k, v.clone());
    }
}

/// Resolved `[test]` and gate test-cache/quarantine policy for an engine run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestPolicyConfig {
    pub config: xqua_home::TestConfig,
    pub pinned_quarantine: BTreeSet<String>,
    pub test_inputs: Vec<String>,
    pub gate_test_cache: GateTestCacheMode,
    pub gate_allow_quarantined: bool,
    pub capability_profile: Option<RuntimeCapabilityProfile>,
}

impl TestPolicyConfig {
    /// Resolve effective test policy from `EngineArgs`, home `Config`, and `Purpose`.
    pub fn resolve(args: &EngineArgs, config: &Config, purpose: Purpose) -> Self {
        let mut test_cfg = args
            .test_config_override
            .clone()
            .unwrap_or_else(|| config.test.clone());
        let gate_test_cache = if purpose == Purpose::Gate {
            args.gate_test_cache.unwrap_or(GateTestCacheMode::Off)
        } else {
            GateTestCacheMode::Off
        };
        if purpose == Purpose::Gate {
            test_cfg.env_isolation = xqua_home::TestEnvIsolation::Strict;
            test_cfg.quarantine_mode = xqua_home::QuarantineMode::Strict;
            test_cfg.filter_prune = false;
            if args.no_test_cache || gate_test_cache == GateTestCacheMode::Off {
                test_cfg.cache = xqua_home::TestCacheMode::Off;
            }
        } else {
            if args.no_test_cache {
                test_cfg.cache = xqua_home::TestCacheMode::Off;
            }
            if args.no_test_prune {
                test_cfg.filter_prune = false;
            }
        }
        if let Some(p) = &args.capability_profile {
            if !p.allow_net {
                test_cfg.network = Some(false);
                tighten_test_sandbox(&mut test_cfg.sandbox);
            }
            if !p.allow_fs {
                test_cfg.strict_ro_workspace = true;
                tighten_test_sandbox(&mut test_cfg.sandbox);
            }
            if !p.allow_env {
                test_cfg.env_isolation = xqua_home::TestEnvIsolation::Strict;
                test_cfg.env_allowlist.clear();
            }
            if !p.allow_process {
                tighten_test_sandbox(&mut test_cfg.sandbox);
            }
        }
        Self {
            config: test_cfg,
            pinned_quarantine: args.pinned_quarantine.clone(),
            test_inputs: args.test_inputs.clone(),
            gate_test_cache,
            gate_allow_quarantined: args.gate_allow_quarantined,
            capability_profile: args.capability_profile.clone(),
        }
    }
}

/// One selected root binary target produced by a build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootBin {
    /// Owning package name.
    pub package: String,
    /// Binary target name.
    pub name: String,
    /// Uplifted path under `<root>/target/<profile>/<name>`.
    pub path: PathBuf,
    /// Owning package's manifest directory.
    pub manifest_dir: PathBuf,
}

/// One selected root benchmark binary produced by `Mode::Bench`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchBin {
    /// Owning package name.
    pub package: String,
    /// Benchmark target name.
    pub name: String,
    /// Compiled binary path under the engine artifact directory.
    pub path: PathBuf,
    /// Owning package's manifest directory.
    pub manifest_dir: PathBuf,
    /// Whether the standard test/bench harness (`--test`) was used.
    pub harness: bool,
}

/// One root artifact uplifted to `<root>/target/[<target>/]<profile>/...`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct UpliftedArtifact {
    /// `"bin"`, `"cdylib"`, or `"staticlib"`.
    pub kind: &'static str,
    /// Target name (binary name for `bin`, crate name for `cdylib`/`staticlib`).
    pub name: String,
    /// Owning workspace package name.
    pub package: String,
    /// Uplifted filesystem path under `<root>/target/[<target>/]<profile>/...`.
    pub path: PathBuf,
    /// Target triple (e.g. `x86_64-unknown-linux-gnu`, `wasm32-unknown-unknown`).
    pub target: String,
    /// Effective profile directory name (e.g. `debug`, `release`, `web`).
    pub profile: String,
    /// Blob id (`xqua/blob/v1`) of the bytes the engine built, taken while the
    /// engine lock was held.
    #[serde(skip)]
    pub blob: Option<String>,
}

/// Everything an engine run needs, resolved and refused before any lock.
pub struct EnginePlan {
    pub(crate) args: EngineArgs,
    pub(crate) manifest_dir: Option<PathBuf>,
    pub(crate) ctx: BridgeContext,
    pub(crate) inputs: PlanInputs,
    pub(crate) root: build_manifest::RootInfo,
    /// Empty until [`resolve`] runs in `prepare`.
    pub(crate) graph: UnitGraph,
    pub(crate) profile: ProfileName,
    pub(crate) target: String,
    pub(crate) explicit_target: bool,
    pub(crate) host_cfgs: Vec<Cfg>,
    pub(crate) target_cfgs: Vec<Cfg>,
    pub(crate) sysroot: PathBuf,
    pub(crate) enginekey: String,
    pub(crate) engine_dir: PathBuf,
    /// Applied `[env]` entries, name to final value.
    pub(crate) config_env: BTreeMap<String, String>,
    pub(crate) default_env: BTreeMap<String, String>,
    /// The `TERM` an `[env]` table declares, whatever the caller has.
    pub(crate) config_term: Option<String>,
    /// The caller's environment, forwarded beneath every rustc unit's own
    /// environment as cargo does; keyed as env-dep values and
    /// through [`EnginePlan::rustc_reads`]. Empty for a gate.
    pub(crate) caller_env: BTreeMap<String, String>,
    /// `HOME`, `CARGO_HOME`, and `RUSTUP_HOME` of this process, for a gate too. They say
    /// which files are the user's and are part of no key.
    pub(crate) user_env: BTreeMap<String, String>,
    /// The forwarded names rustc reads without listing them in dep-info
    /// (`RUSTC_*`, `SOURCE_DATE_EPOCH`), folded into every `rustc_pre` and
    /// recorded in the receipt.
    pub(crate) rustc_reads: BTreeMap<String, String>,
    pub jobs: u32,
    pub(crate) rustdoc: PathBuf,
    /// The `rustfmt` beside the resolved `rustc`, when that component is
    /// installed. Build scripts get it as `RUSTFMT`.
    pub(crate) rustfmt: Option<PathBuf>,
    /// `<toolchain_bin>/clippy-driver`, resolved only when `args.mode == Mode::Clippy`.
    pub(crate) clippy_driver: Option<PathBuf>,
    /// Vendored registry manifests from the dev plan cache, keyed
    /// `name-version`. `None` means parse them from the vendor dir.
    pub(crate) registry_manifests: Option<BTreeMap<String, BuildManifest>>,
    /// Write the dev plan cache after a fresh registry load.
    pub(crate) write_plan_cache: bool,
    /// Digest of [`EnginePlan::cfgs`], part of the plan-cache key.
    pub(crate) cfgs_digest: String,
    /// Effective ReadPatch verification mode (`args.read_patch` or `config.build_read_patch`).
    pub(crate) read_patch: ReadPatchMode,
    /// Whether this run compiles incrementally, decided once.
    pub(crate) incremental: Incremental,
    /// Validated effective target directory.
    pub(crate) target_dir: ResolvedTargetDir,
    /// Canonical containment root when `ctx.session.is_some() || ctx.purpose == Purpose::Gate`.
    pub(crate) containment_root: Option<PathBuf>,
    /// Resolved rustflags, linkers, and Dev cross-toolchain script env.
    pub(crate) flags: flags::ResolvedFlags,
    /// True if `args.rustc_args` contains `--remap-path-prefix`, `-L`, `-l`,
    /// `-C linker=`, or `-C link-arg=@`.
    pub(crate) rustc_args_forces_checkout: bool,
    /// Resolved `[test]` and gate test-cache/quarantine policy.
    pub(crate) test_policy: TestPolicyConfig,
    /// Resolved dev-only codegen backend (`llvm` or `cranelift`).
    pub(crate) dev_codegen: ResolvedDevCodegen,
    /// Resolved differential binary splicer policy.
    pub(crate) link_splice: ResolvedLinkSplice,
}

/// Resolved dev-only codegen backend for this run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ResolvedDevCodegen {
    pub(crate) requested: DevCodegen,
    pub(crate) active: DevCodegen,
    pub(crate) why_llvm: Option<&'static str>,
    pub(crate) backend_digest: Option<String>,
}

/// Resolved differential binary splicer mode for this run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ResolvedLinkSplice {
    pub(crate) requested: xqua_home::LinkSplice,
    pub(crate) active: xqua_home::LinkSplice,
    pub(crate) why_off: Option<&'static str>,
}

impl EnginePlan {
    /// The enginekey naming this run's engine dir.
    pub fn enginekey(&self) -> &str {
        &self.enginekey
    }

    /// The engine dir.
    pub fn engine_dir(&self) -> &Path {
        &self.engine_dir
    }

    /// The pending vendor id.
    pub fn vendor_id(&self) -> &str {
        &self.inputs.vendor_id
    }

    /// The resolved toolchain id.
    pub fn toolchain_id(&self) -> &str {
        &self.inputs.toolchain.identity.id
    }

    /// True when `xqua.lock` has no pin for this host.
    pub fn unpinned(&self) -> bool {
        self.inputs.unpinned
    }

    /// The workspace root.
    pub fn workspace_root(&self) -> &Path {
        &self.inputs.workspace_root
    }

    /// Number of units in the graph.
    pub fn unit_count(&self) -> usize {
        self.graph.len()
    }

    /// Runnable test targets selected in this plan's graph.
    pub fn selected_test_targets(&self) -> Vec<crate::AffectedTarget> {
        self.graph.selected_test_targets()
    }

    /// Checkable targets selected in this plan's graph.
    pub fn selected_check_targets(&self) -> Vec<crate::AffectedCheckTarget> {
        self.graph.selected_check_targets()
    }

    /// The parsed arguments.
    pub fn args(&self) -> &EngineArgs {
        &self.args
    }

    /// Resolved ReadPatch mode.
    pub fn read_patch_mode(&self) -> ReadPatchMode {
        self.read_patch
    }

    /// Effective target directory.
    pub fn target_dir(&self) -> &Path {
        self.target_dir.path()
    }

    /// Resolved test policy configuration.
    pub fn test_policy(&self) -> &TestPolicyConfig {
        &self.test_policy
    }

    /// Set when no sandbox may open the target directory to the programs it runs.
    pub fn withheld_target_dir(&self) -> Option<WithheldTargetDir> {
        self.target_dir.withheld()
    }

    /// How `target_dir` was resolved.
    pub fn target_dir_source(&self) -> TargetDirSource {
        self.target_dir.source()
    }

    /// Canonical containment root in session or gate mode (`None` in standalone dev).
    pub fn containment_root(&self) -> Option<&Path> {
        self.containment_root.as_deref()
    }

    pub(crate) fn rustflags_for(&self, kind: graph::CompileKind) -> &[String] {
        match kind {
            graph::CompileKind::Host => &self.flags.host_rustflags,
            graph::CompileKind::Target => &self.flags.target_rustflags,
        }
    }

    pub(crate) fn linker_for(&self, kind: graph::CompileKind) -> Option<&flags::ResolvedLinker> {
        match kind {
            graph::CompileKind::Host => self.flags.host_linker.as_ref(),
            graph::CompileKind::Target => self.flags.target_linker.as_ref(),
        }
    }

    pub(crate) fn unit_forces_checkout(&self, unit: usize) -> bool {
        let u = &self.graph.units[unit];
        let linker_configured = self.linker_for(u.key.kind).is_some();
        let flags_force = match u.key.kind {
            graph::CompileKind::Host => self.flags.host_forces_checkout,
            graph::CompileKind::Target => self.flags.target_forces_checkout,
        };
        let extra_force = !u.key.extra_rustc_args.is_empty() && self.rustc_args_forces_checkout;
        linker_configured || flags_force || extra_force
    }

    /// Uplift directory: `<target_dir>/<target>/<profile-dir>` when `--target`
    /// was explicitly passed, else `<target_dir>/<profile-dir>`.
    pub fn target_profile_dir(&self) -> PathBuf {
        let target_dir = self.target_dir.path();
        if self.explicit_target {
            target_dir.join(&self.target).join(self.profile.dir())
        } else {
            target_dir.join(self.profile.dir())
        }
    }

    pub(crate) fn is_external_path_pkg(&self, pkg: usize) -> bool {
        let p = &self.graph.packages[pkg];
        p.registry.is_none() && !p.manifest.dir.starts_with(&self.inputs.workspace_root)
    }

    /// The workspace root and the path packages of the checkout outside of it, open for
    /// sandbox rules, because another task could replace them later. A directory outside
    /// the checkout is out of its reach, and one named through a link keeps its path.
    pub(crate) fn hold_roots(&self, host: &Host<'_>) -> Result<Vec<Arc<HeldDir>>> {
        let mut dirs = BTreeSet::from([self.workspace_root()]);
        for (index, package) in self.graph.packages.iter().enumerate() {
            let dir = package.manifest.dir.as_path();
            if self.is_external_path_pkg(index)
                && dir.starts_with(canon_simplified(host, &self.ctx.root))
                && canon_simplified(host, dir) == dir
            {
                dirs.insert(dir);
            }
        }
        dirs.into_iter()
            .map(|dir| HeldDir::open(dir).map(Arc::new))
            .collect::<std::io::Result<_>>()
            .map_err(|error| Error::from_io("sandbox.setup_failed", error))
    }

    /// Count of resolved path packages whose canonical manifest directory lies
    /// outside `canon(ctx.root)` (not covered by the sealed `worktree` tree).
    pub(crate) fn external_path_deps_outside_root(&self, host: &Host<'_>) -> usize {
        let canon_root = canon_simplified(host, &self.ctx.root);
        self.graph
            .packages
            .iter()
            .filter(|p| {
                p.registry.is_none()
                    && !canon_simplified(host, &p.manifest.dir).starts_with(&canon_root)
            })
            .count()
    }

    /// Root binary targets selected by this plan, in graph order.
    pub fn root_bins(&self) -> Vec<RootBin> {
        let dest = self.target_profile_dir();
        let naming = rustc_args::TargetNaming::from_cfgs(&self.target_cfgs);
        let mut out = Vec::new();
        for u in &self.graph.units {
            if !u.root || u.key.mode != graph::UnitMode::Build {
                continue;
            }
            let manifest = &self.graph.packages[u.key.pkg].manifest;
            match u.key.target {
                graph::Target::Bin(index) => {
                    let bin = &manifest.bins[index];
                    let filename = rustc_args::target_artifact_name(
                        &naming,
                        rustc_args::ArtifactKind::Bin,
                        &bin.name,
                    );
                    out.push(RootBin {
                        package: manifest.name.clone(),
                        name: bin.name.clone(),
                        path: dest.join(filename),
                        manifest_dir: manifest.dir.clone(),
                    });
                }
                graph::Target::Example(index) => {
                    let ex = &manifest.examples[index];
                    let filename = rustc_args::target_artifact_name(
                        &naming,
                        rustc_args::ArtifactKind::Bin,
                        &ex.name,
                    );
                    out.push(RootBin {
                        package: manifest.name.clone(),
                        name: ex.name.clone(),
                        path: dest.join("examples").join(filename),
                        manifest_dir: manifest.dir.clone(),
                    });
                }
                _ => {}
            }
        }
        out
    }
}

pub(crate) fn canon_simplified(host: &Host<'_>, path: &Path) -> PathBuf {
    let resolved = host
        .fs
        .canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf());
    xqua_os::simplify_windows_verbatim(resolved)
}

/// The 16 hex enginekey.
pub fn enginekey(
    checkout_id: &str,
    toolchain_id: &str,
    target: &str,
    flags_digest: &str,
) -> String {
    hex_trunc(
        &hash(
            "xqua/enginekey/v1",
            &[
                checkout_id.as_bytes(),
                toolchain_id.as_bytes(),
                target.as_bytes(),
                flags_digest.as_bytes(),
            ],
        ),
        8,
    )
}

/// The 16 hex enginekey for `workspace_root`, identical to [`enginekey`] when
/// `workspace_root` canonicalizes to `ctx_root`, and domain-separated under
/// `"xqua/enginekey-subws/v1"` otherwise.
pub fn enginekey_for_workspace(
    host: &Host<'_>,
    checkout_id: &str,
    toolchain_id: &str,
    target: &str,
    flags_digest: &str,
    ctx_root: &Path,
    workspace_root: &Path,
) -> String {
    let root_canon = canon_simplified(host, ctx_root);
    let ws_canon = canon_simplified(host, workspace_root);
    if ws_canon == root_canon {
        return enginekey(checkout_id, toolchain_id, target, flags_digest);
    }
    let ws_rel = build_manifest::relative_to(&root_canon, &ws_canon)
        .unwrap_or(ws_canon)
        .to_string_lossy()
        .replace('\\', "/");
    hex_trunc(
        &hash(
            "xqua/enginekey-subws/v1",
            &[
                checkout_id.as_bytes(),
                toolchain_id.as_bytes(),
                target.as_bytes(),
                flags_digest.as_bytes(),
                ws_rel.as_bytes(),
            ],
        ),
        8,
    )
}

fn refuse(code: &str, why: impl std::fmt::Display) -> Error {
    Error::operational(code, format!("{why}; use --via cargo"))
}

/// Plan one engine run. Holds no lock.
pub fn plan(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    ctx: &BridgeContext,
    args: &EngineArgs,
    config: &Config,
) -> Result<EnginePlan> {
    let caller_cwd = ctx.root.join(ctx.cwd_rel.as_str());
    plan_with_cwd(host, home, cas, ctx, args, config, &caller_cwd)
}

/// Plan one engine run with an explicit caller working directory (used for
/// relative `--target-dir` and `CARGO_TARGET_DIR` in Dev runs; ignored in
/// `Purpose::Gate`, which always anchors at `canon(ctx.root)`). Holds no lock.
pub fn plan_with_cwd(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    ctx: &BridgeContext,
    args: &EngineArgs,
    config: &Config,
    caller_cwd: &Path,
) -> Result<EnginePlan> {
    if std::env::var_os(IN_ACTION_ENV).is_some() {
        return Err(refuse(
            "conformance.nested_engine",
            format!(
                "{IN_ACTION_ENV} is set: the native engine never runs inside another xqua action"
            ),
        ));
    }
    if !cfg!(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows"
    )) {
        return Err(refuse(
            "conformance.platform_unsupported",
            "the native engine runs on Linux, macOS, and Windows only",
        ));
    }
    if ctx.purpose == Purpose::Gate {
        crate::argv::reject_gate_test_overrides(&args.argv)?;
        if args.rerun_flaky
            || args.no_test_prune
            || args.quarantine_list
            || args.quarantine_clear.is_some()
        {
            return Err(Error::usage(
                "gate.override_forbidden",
                "a gate run never accepts --rerun-flaky, --no-test-prune, --quarantine-list, or --quarantine-clear",
            ));
        }
    }
    let test_policy = TestPolicyConfig::resolve(args, config, ctx.purpose);
    let explicit_target = args.target.is_some();
    let target = args
        .target
        .clone()
        .unwrap_or_else(|| HOST_TRIPLE.to_string());
    if args.mode == crate::Mode::Test && target != HOST_TRIPLE && (!args.no_run || args.doc) {
        return Err(refuse(
            "conformance.cross_test_unsupported",
            format!("cannot execute tests for non-host target `{target}`"),
        ));
    }
    if args.mode == crate::Mode::Bench && target != HOST_TRIPLE && !args.no_run {
        return Err(refuse(
            "conformance.cross_bench_unsupported",
            format!("cannot execute benchmarks for non-host target `{target}`"),
        ));
    }
    let canon_ctx_root = canon_simplified(host, &ctx.root);
    let effective_cwd = match ctx.purpose {
        Purpose::Gate => canon_ctx_root.clone(),
        Purpose::Dev => caller_cwd.to_path_buf(),
    };
    let validated_manifest_path = if let Some(raw) = &args.manifest_path {
        Some(xqua_eco_rust::manifest::resolve_manifest_path(
            host,
            &effective_cwd,
            raw,
        )?)
    } else {
        None
    };
    let manifest_dir = validated_manifest_path
        .as_deref()
        .and_then(Path::parent)
        .map(Path::to_path_buf);
    let path_policy = PathPolicy::for_native(ctx);
    let cached = if ctx.purpose == Purpose::Dev {
        let cwd = ctx.root.join(ctx.cwd_rel.as_str());
        let cache_start = manifest_dir.as_deref().unwrap_or(&cwd);
        xqua_bridge::plan_cache::load_for_target_at(host, home, cache_start, &target)
    } else {
        None
    };
    let reuse = cached
        .as_ref()
        .map(|hit| xqua_bridge::plan_cache::PlanReuse {
            lock: hit.lock.clone(),
            trees: hit.trees.clone(),
        });
    let options = PlanOptions {
        manifest_path: validated_manifest_path,
        path_policy,
        caller_cwd: Some(effective_cwd.clone()),
    };
    let mut inputs = xqua_bridge::plan_inputs_with_options(host, home, cas, ctx, reuse, &options)?;
    let mut process_env: BTreeMap<String, String> = BTreeMap::new();
    for (name, value) in std::env::vars_os() {
        if let (Ok(name), Ok(value)) = (name.into_string(), value.into_string()) {
            xqua_os::env_upsert(&mut process_env, &name, value);
        }
    }
    check_rustc_override_env(&process_env)?;
    let user_env = ["HOME", "CARGO_HOME", "RUSTUP_HOME"]
        .into_iter()
        .filter_map(|name| {
            Some((
                name.to_string(),
                xqua_os::env_get(&process_env, name)?.into(),
            ))
        })
        .collect();
    // A gate builds from the engine's fixed environment only.
    let mut caller_env = match ctx.purpose {
        Purpose::Gate => BTreeMap::new(),
        Purpose::Dev => process_env,
    };
    // A parent xqua sets these for its tests. They are no input of anything.
    xqua_os::env_remove(&mut caller_env, xqua_bridge::CRATES_HELD_ENV);
    xqua_os::env_remove(&mut caller_env, xqua_os::IN_SUITE_ENV);
    check_env(&caller_env, args.mode)?;
    if inputs.toolchain.cargo.is_none() {
        xqua_os::env_remove(&mut caller_env, "CARGO");
    }
    let rustc_reads = caller_env
        .iter()
        .filter(|(name, _)| rustc_reads(name))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    let default_env = default_env(&BTreeMap::new());
    // The cargo home config cargo itself would load for this
    // environment, under the same deny rules as the repository's.
    // Gates never load caller $CARGO_HOME configs.
    let cargo_home = match ctx.purpose {
        Purpose::Gate => None,
        Purpose::Dev => CargoHome::from_env(&caller_env),
    };
    let home_configs = match &cargo_home {
        Some(cargo_home) => xqua_bridge::scan_cargo_home(host, cargo_home.dir())?
            .into_iter()
            .filter(|config| !inputs.configs.iter().any(|seen| seen.path == config.path))
            .collect(),
        None => Vec::new(),
    };
    if !home_configs.is_empty() {
        inputs.configs.extend(home_configs.iter().cloned());
        inputs.configs.sort_by(|a, b| a.path.cmp(&b.path));
        inputs.flags_digest = xqua_bridge::flags_digest(
            (ctx.purpose == Purpose::Dev)
                .then(|| xqua_os::env_get(&caller_env, "RUSTFLAGS"))
                .flatten(),
            &inputs
                .configs
                .iter()
                .map(|config| {
                    (
                        config.path.to_string_lossy().into_owned(),
                        config.sha256.clone(),
                    )
                })
                .collect::<Vec<_>>(),
        );
    }
    let in_session_or_gate = ctx.session.is_some() || ctx.purpose == Purpose::Gate;
    let containment_root = in_session_or_gate.then_some(canon_ctx_root);
    let target_dir = resolve_target_dir(
        host,
        &TargetDirRequest {
            cli_target_dir: args.target_dir.as_deref(),
            env: TargetDirEnv::for_purpose(ctx.purpose, &caller_env),
            configs: &inputs.configs,
            caller_cwd: &effective_cwd,
            workspace_root: &inputs.workspace_root,
            ctx_root: &ctx.root,
            home_root: home.root(),
            default_home: home.default_root(),
            cargo_home: cargo_home.as_ref(),
            policy: path_policy,
            in_session_or_gate,
        },
    )?;
    let (mut host_cfgs, sysroot) =
        probe_cfg(host, home, &inputs.toolchain, &inputs.workspace_root, None)?;
    let mut target_cfgs = if target == HOST_TRIPLE {
        host_cfgs.clone()
    } else {
        let (cfgs, _) = probe_cfg(
            host,
            home,
            &inputs.toolchain,
            &inputs.workspace_root,
            Some(&target),
        )?;
        verify_target_std(host, &sysroot, &target)?;
        cfgs
    };
    let rustc_args_forces_checkout = if !args.rustc_args.is_empty() {
        flags::validate_rustflags(&args.rustc_args, ctx.purpose, "xqua rustc --")?.forces_checkout
    } else {
        false
    };
    let flags = flags::resolve_flags(
        ctx.purpose,
        &inputs.configs,
        &caller_env,
        &effective_cwd,
        HOST_TRIPLE,
        &host_cfgs,
        &target,
        &target_cfgs,
        explicit_target,
    )?;
    if !flags.target_rustflags.is_empty() {
        target_cfgs = probe_cfg_with_flags(
            host,
            home,
            &inputs.toolchain,
            &inputs.workspace_root,
            Some(&target),
            &flags.target_rustflags,
        )?;
        if !explicit_target {
            host_cfgs = target_cfgs.clone();
        }
    }
    check_configs(&inputs, HOST_TRIPLE, &host_cfgs)?;
    if target != HOST_TRIPLE || target_cfgs != host_cfgs {
        check_configs(&inputs, &target, &target_cfgs)?;
    }
    let profile = ProfileName::from_cli(args.mode, args.release, args.profile.as_deref());
    let root_manifest = inputs.workspace.manifest_path.clone();
    let root =
        build_manifest::parse_root_for_profile(host, &root_manifest, Some(profile.as_str()))?;
    let engine_flags_digest = if flags.host_rustflags.is_empty()
        && flags.target_rustflags.is_empty()
        && flags.host_linker.is_none()
        && flags.target_linker.is_none()
    {
        inputs.flags_digest.clone()
    } else {
        let payload = keys::canon(&(
            &flags.host_rustflags,
            &flags.target_rustflags,
            flags.host_linker.as_ref().map(|l| &l.arg),
            flags.target_linker.as_ref().map(|l| &l.arg),
        ));
        hex_encode(&hash(
            "xqua/engine-flags/v1",
            &[inputs.flags_digest.as_bytes(), &payload],
        ))
    };
    let enginekey = enginekey_for_workspace(
        host,
        &ctx.checkout_id,
        &inputs.toolchain.identity.id,
        &target,
        &engine_flags_digest,
        &ctx.root,
        &inputs.workspace_root,
    );
    let engine_dir = home.path("build/engine/dirs").join(&enginekey);
    let config_term = xqua_os::env_get(
        &config_env(&inputs, &home_configs, &BTreeMap::new()),
        "TERM",
    )
    .map(str::to_string);
    let config_env = config_env(&inputs, &home_configs, &caller_env);
    if args.mode == crate::Mode::Clippy {
        check_clippy_env(&config_env)?;
    }
    let clippy_driver = if args.mode == crate::Mode::Clippy {
        let driver = inputs
            .toolchain
            .rustc
            .with_file_name(format!("clippy-driver{}", std::env::consts::EXE_SUFFIX));
        if host.fs.metadata(&driver).is_err() {
            return Err(Error::operational(
                "toolchain.component_missing",
                format!(
                    "{} is missing; install clippy for toolchain `{}`",
                    driver.display(),
                    inputs.toolchain.channel
                ),
            ));
        }
        Some(driver)
    } else {
        None
    };
    let cfgs_digest = if target == HOST_TRIPLE && host_cfgs == target_cfgs {
        xqua_bridge::plan_cache::cfgs_digest(&host_cfgs)
    } else {
        let host_d = xqua_bridge::plan_cache::cfgs_digest(&host_cfgs);
        let target_d = xqua_bridge::plan_cache::cfgs_digest(&target_cfgs);
        hex_encode(&hash(
            "xqua/cfgs-cross/v1",
            &[host_d.as_bytes(), target_d.as_bytes()],
        ))
    };
    let (registry_manifests, write_plan_cache) = match cached {
        Some(hit) if hit.manifests.contains_key(&cfgs_digest) => {
            (hit.manifests.get(&cfgs_digest).cloned(), false)
        }
        Some(_) => {
            inputs.lock = xqua_eco_rust::CargoLock::parse(&inputs.lock_bytes)
                .map_err(|error| Error::operational(error.code, error.message))?;
            inputs.trees = xqua_fetch::locked_registry_trees(host, home, cas, &inputs.lock)?;
            (None, true)
        }
        None => (None, ctx.purpose == Purpose::Dev),
    };
    let budget = Budget::for_jobs(config, args.jobs).max_jobs();
    let jobs = args.jobs.unwrap_or(budget).min(budget).max(1);
    let rustdoc = inputs
        .toolchain
        .rustc
        .with_file_name(format!("rustdoc{}", std::env::consts::EXE_SUFFIX));
    let rustfmt = Some(rustdoc.with_file_name(format!("rustfmt{}", std::env::consts::EXE_SUFFIX)))
        .filter(|path| path.is_file());
    let read_patch = args.read_patch.unwrap_or(config.build_read_patch);
    let (is_release, profile_chain) = crate::profile::chain(&root.profiles, &profile);
    let mut primary_opt_level = if is_release { "3" } else { "0" };
    let mut primary_lto_on = false;
    for p in &profile_chain {
        if let Some(o) = &p.opt_level {
            primary_opt_level = o.as_str();
        }
        if let Some(l) = p.lto {
            primary_lto_on = !matches!(
                crate::profile::LtoSetting::from(l),
                crate::profile::LtoSetting::False | crate::profile::LtoSetting::Off
            );
        }
    }
    let dev_codegen = resolve_dev_codegen(
        host,
        args,
        config,
        ctx.purpose,
        is_release,
        &sysroot,
        &inputs.toolchain.version.full,
        &inputs.toolchain.channel,
    )?;
    let link_splice = resolve_link_splice(
        args,
        config,
        ctx.purpose,
        is_release,
        primary_opt_level,
        primary_lto_on,
        &target,
        &flags,
    )?;
    let incremental = Incremental::decide(
        &incremental::Asked {
            mode: args.incremental.unwrap_or(config.build_incremental),
            purpose: ctx.purpose,
            off: args.incremental_off.or_else(|| {
                (dev_codegen.active == DevCodegen::Cranelift)
                    .then_some(incremental::OffWhy::DevCodegen)
            }),
            cargo_env: xqua_os::env_get(&caller_env, "CARGO_INCREMENTAL"),
            release: is_release,
        },
        &incremental::Machine {
            boot: &incremental::boot,
            is_local: &|| {
                let kind = host.fs.fs_kind(&engine_dir);
                kind.is_ok_and(|kind| kind == xqua_os::FsKind::Local)
            },
            has_room: &|| {
                let free = xqua_os::free_bytes(home.root()).ok().flatten();
                free.is_none_or(|free| free >= config.build_low_disk_bytes)
            },
        },
    );
    Ok(EnginePlan {
        args: args.clone(),
        manifest_dir,
        ctx: ctx.clone(),
        inputs,
        root,
        graph: UnitGraph::pending(),
        profile,
        target,
        explicit_target,
        host_cfgs,
        target_cfgs,
        sysroot,
        enginekey,
        engine_dir,
        config_env,
        config_term,
        default_env,
        caller_env,
        user_env,
        rustc_reads,
        jobs,
        rustdoc,
        rustfmt,
        clippy_driver,
        registry_manifests,
        write_plan_cache,
        cfgs_digest,
        read_patch,
        incremental,
        target_dir,
        containment_root,
        flags,
        rustc_args_forces_checkout,
        test_policy,
        dev_codegen,
        link_splice,
    })
}

#[allow(clippy::too_many_arguments)]
fn resolve_link_splice(
    args: &EngineArgs,
    config: &Config,
    purpose: Purpose,
    is_release: bool,
    opt_level: &str,
    lto_on: bool,
    target: &str,
    flags: &flags::ResolvedFlags,
) -> Result<ResolvedLinkSplice> {
    use xqua_home::LinkSplice;
    let requested = args.link_splice.unwrap_or(config.build_link_splice);
    if requested == LinkSplice::Off {
        return Ok(ResolvedLinkSplice {
            requested,
            active: LinkSplice::Off,
            why_off: None,
        });
    }
    if purpose == Purpose::Gate {
        if args.link_splice_explicit || requested == LinkSplice::Require {
            return Err(Error::usage(
                "gate.link_splice_forbidden",
                "--link-splice is forbidden in gates",
            ));
        }
        return Ok(ResolvedLinkSplice {
            requested,
            active: LinkSplice::Off,
            why_off: Some("gate"),
        });
    }
    if args.link_splice_forbid_prove {
        if args.link_splice_explicit || requested == LinkSplice::Require {
            return Err(Error::usage(
                "build.link_splice_forbidden",
                "--link-splice is forbidden in xqua prove",
            ));
        }
        return Ok(ResolvedLinkSplice {
            requested,
            active: LinkSplice::Off,
            why_off: Some("prove"),
        });
    }
    if is_release {
        if args.link_splice_explicit || requested == LinkSplice::Require {
            return Err(Error::usage(
                "build.link_splice_forbidden",
                "--link-splice is forbidden with --release or release profiles",
            ));
        }
        return Ok(ResolvedLinkSplice {
            requested,
            active: LinkSplice::Off,
            why_off: Some("release"),
        });
    }
    if opt_level != "0" {
        if args.link_splice_explicit || requested == LinkSplice::Require {
            return Err(Error::usage(
                "build.link_splice_forbidden",
                "--link-splice is forbidden when opt-level != 0",
            ));
        }
        return Ok(ResolvedLinkSplice {
            requested,
            active: LinkSplice::Off,
            why_off: Some("opt_level"),
        });
    }
    if lto_on {
        if args.link_splice_explicit || requested == LinkSplice::Require {
            return Err(Error::usage(
                "build.link_splice_forbidden",
                "--link-splice is forbidden when lto is enabled",
            ));
        }
        return Ok(ResolvedLinkSplice {
            requested,
            active: LinkSplice::Off,
            why_off: Some("lto"),
        });
    }
    if target != HOST_TRIPLE {
        if requested == LinkSplice::Require {
            return Err(Error::usage(
                "build.link_splice_forbidden",
                "--link-splice require is unsupported for cross-target builds",
            ));
        }
        return Ok(ResolvedLinkSplice {
            requested,
            active: LinkSplice::Off,
            why_off: Some("cross_target"),
        });
    }
    let has_custom_linker = flags.target_linker.is_some()
        || args
            .rustc_args
            .windows(2)
            .any(|w| w[0] == "-C" && w[1].starts_with("linker="))
        || args.rustc_args.iter().any(|a| a.starts_with("-Clinker="));
    if has_custom_linker {
        if requested == LinkSplice::Require {
            return Err(Error::usage(
                "build.link_splice_forbidden",
                "--link-splice require cannot override a custom -C linker=",
            ));
        }
        return Ok(ResolvedLinkSplice {
            requested,
            active: LinkSplice::Off,
            why_off: Some("custom_linker"),
        });
    }
    Ok(ResolvedLinkSplice {
        requested,
        active: requested,
        why_off: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn resolve_dev_codegen(
    host: &Host<'_>,
    args: &EngineArgs,
    config: &Config,
    purpose: Purpose,
    is_release: bool,
    sysroot: &Path,
    rustc_vv: &str,
    channel: &str,
) -> Result<ResolvedDevCodegen> {
    let requested = args.dev_codegen.unwrap_or(config.build_dev_codegen);
    if requested == DevCodegen::Llvm {
        return Ok(ResolvedDevCodegen {
            requested,
            active: DevCodegen::Llvm,
            why_llvm: None,
            backend_digest: None,
        });
    }
    if purpose == Purpose::Gate {
        if args.dev_codegen_explicit {
            return Err(Error::usage(
                "gate.dev_codegen_forbidden",
                "--dev-codegen cranelift is forbidden in gates",
            ));
        }
        return Ok(ResolvedDevCodegen {
            requested,
            active: DevCodegen::Llvm,
            why_llvm: Some("gate"),
            backend_digest: None,
        });
    }
    if args.dev_codegen_forbid_prove {
        if args.dev_codegen_explicit {
            return Err(Error::usage(
                "build.dev_codegen_forbidden",
                "--dev-codegen cranelift is forbidden in xqua prove",
            ));
        }
        return Ok(ResolvedDevCodegen {
            requested,
            active: DevCodegen::Llvm,
            why_llvm: Some("prove"),
            backend_digest: None,
        });
    }
    if is_release {
        if args.dev_codegen_explicit {
            return Err(Error::usage(
                "build.dev_codegen_forbidden",
                "--dev-codegen cranelift is forbidden with --release or release profiles",
            ));
        }
        return Ok(ResolvedDevCodegen {
            requested,
            active: DevCodegen::Llvm,
            why_llvm: Some("release"),
            backend_digest: None,
        });
    }
    let allow_stable = {
        #[cfg(feature = "test-hooks")]
        {
            std::env::var_os("XQUA_TEST_ALLOW_CRANELIFT_STABLE").is_some_and(|v| v == "1")
        }
        #[cfg(not(feature = "test-hooks"))]
        {
            false
        }
    };
    let is_nightly = rustc_vv.contains("-nightly") || rustc_vv.contains("-dev") || allow_stable;
    let backend_path = find_cranelift_backend(host, sysroot);
    if !is_nightly || backend_path.is_none() {
        return Err(Error::operational(
            "build.codegen_backend_missing",
            format!(
                "dev codegen backend 'cranelift' is unavailable for toolchain `{channel}`: install a nightly toolchain with `rustup component add rustc-codegen-cranelift-preview`"
            ),
        ));
    }
    let backend_path = backend_path.expect("checked above");
    let bytes = host.fs.read(&backend_path).map_err(|e| {
        Error::operational(
            "build.codegen_backend_missing",
            format!(
                "failed to read Cranelift backend {}: {e}",
                backend_path.display()
            ),
        )
    })?;
    let backend_digest = hex_encode(&xqua_cas::hash::hash_bytes(
        "xqua/codegen-backend/v1",
        &bytes,
    ));
    Ok(ResolvedDevCodegen {
        requested,
        active: DevCodegen::Cranelift,
        why_llvm: None,
        backend_digest: Some(backend_digest),
    })
}

fn find_cranelift_backend(host: &Host<'_>, sysroot: &Path) -> Option<PathBuf> {
    let dir = sysroot
        .join("lib")
        .join("rustlib")
        .join(HOST_TRIPLE)
        .join("codegen-backends");
    let entries = host.fs.read_dir(&dir).ok()?;
    for entry in entries {
        if entry.is_dir {
            continue;
        }
        let name = entry.name.as_str();
        let matches = if cfg!(windows) {
            name.starts_with("rustc_codegen_cranelift") && name.ends_with(".dll")
        } else if cfg!(target_os = "macos") {
            name.starts_with("librustc_codegen_cranelift") && name.ends_with(".dylib")
        } else {
            name.starts_with("librustc_codegen_cranelift") && name.ends_with(".so")
        };
        let path = dir.join(name);
        if matches && host.fs.metadata(&path).is_ok() {
            return Some(path);
        }
    }
    None
}

/// Load every package from the member manifests and the verified crate dirs,
/// refuse what the engine does not support, select, resolve features, and
/// build the unit graph. Called with ranks 21 and 26 held, before any compile.
pub(crate) fn resolve(host: &Host<'_>, home: &Home, plan: &mut EnginePlan) -> Result<()> {
    let (inputs, args, ctx, root) = (&plan.inputs, &plan.args, &plan.ctx, &plan.root);
    let include_dev = args.mode == crate::Mode::Test
        || args.mode == crate::Mode::Bench
        || args.tests
        || !args.test.is_empty()
        || args.examples
        || !args.example.is_empty()
        || args.all_targets;
    let canon_ctx_root = canon_simplified(host, &ctx.root);
    let containment_ceiling = (PathPolicy::for_native(ctx) == PathPolicy::ContainmentRoot)
        .then_some(canon_ctx_root.as_path());
    let packages = load_packages(
        host,
        inputs,
        containment_ceiling,
        &plan.target,
        &plan.target_cfgs,
        HOST_TRIPLE,
        &plan.host_cfgs,
        include_dev,
        plan.registry_manifests.as_ref(),
    )?;
    if plan.write_plan_cache {
        let mut manifests = BTreeMap::new();
        for pkg in &packages {
            if pkg.registry.is_some() {
                manifests.insert(
                    format!("{}-{}", pkg.manifest.name, pkg.manifest.version),
                    pkg.manifest.clone(),
                );
            }
        }
        xqua_bridge::plan_cache::store(
            host,
            home,
            &xqua_bridge::plan_cache::PlanCacheStore {
                crates: &inputs.crates,
                vendor_id: &inputs.vendor_id,
                lock_bytes: &inputs.lock_bytes,
                target: &plan.target,
                cfgs_digest: &plan.cfgs_digest,
                lock: &inputs.lock,
                trees: &inputs.trees,
                manifests: &manifests,
            },
        );
    }
    let canon_ws_root = canon_simplified(host, &inputs.workspace_root);
    let is_v1 = check_resolver(&root.resolver, &packages, &canon_ws_root)?;
    let mut seen_links: BTreeMap<&str, &str> = BTreeMap::new();
    for pkg in &packages {
        if let Some(links) = &pkg.manifest.links
            && let Some(other) = seen_links.insert(links, &pkg.manifest.name)
        {
            return Err(refuse(
                "conformance.links_duplicate",
                format!(
                    "`{}` and `{other}` both declare links = \"{links}\"",
                    pkg.manifest.name
                ),
            ));
        }
    }
    let selection_dir = match &plan.manifest_dir {
        Some(dir) => dir.clone(),
        None => canon_simplified(host, &ctx.root.join(ctx.cwd_rel.as_str())),
    };
    let selection = select(
        host,
        &packages,
        args,
        &selection_dir,
        &canon_ws_root,
        &root.default_members,
    )?;
    if !args.quiet
        && let Some(note) = left_out_note(
            host,
            &packages,
            args,
            &selection,
            &inputs.workspace.members,
            &canon_ws_root,
            &root.default_members,
        )
    {
        eprintln!("{note}");
    }
    let feature_map = features::resolve_with_mode(&packages, &selection, include_dev, is_v1)?;
    let selected: Vec<usize> = selection.iter().map(|(pkg, _)| *pkg).collect();
    let filter_prune_active = plan.ctx.purpose == Purpose::Dev
        && args.mode == crate::Mode::Test
        && !args.no_run
        && !args.no_test_prune
        && plan.test_policy.config.filter_prune;
    let effective_args;
    let build_args = if !filter_prune_active
        && (!args.pruned_targets.is_empty() || !args.pruned_doctests.is_empty())
    {
        effective_args = {
            let mut cloned = args.clone();
            cloned.pruned_targets.clear();
            cloned.pruned_doctests.clear();
            cloned
        };
        &effective_args
    } else {
        args
    };
    let mut graph = graph::build(
        packages,
        &BuildInputs {
            features: &feature_map,
            profiles: &root.profiles,
            profile: plan.profile.clone(),
            mode: args.mode,
            args: build_args,
            toolchain_id: &inputs.toolchain.identity.id,
            target: &plan.target,
            explicit_target: plan.explicit_target,
            selected: &selected,
        },
    )?;
    if filter_prune_active && (!args.pruned_doctests.is_empty() || !args.pruned_targets.is_empty())
    {
        let mut kept_doctests = Vec::with_capacity(graph.doctests.len());
        for dt in graph.doctests {
            let manifest = &graph.packages[dt.pkg].manifest;
            let pkg_name = &manifest.name;
            let lib_name = manifest.lib.as_ref().map(|l| l.name.as_str());
            let pruned = args.pruned_doctests.contains(pkg_name)
                || args.pruned_targets.contains(&AffectedTarget {
                    package: pkg_name.clone(),
                    kind: AffectedTargetKind::Doctest,
                    name: dt.crate_name.clone(),
                })
                || lib_name.is_some_and(|ln| {
                    args.pruned_targets.contains(&AffectedTarget {
                        package: pkg_name.clone(),
                        kind: AffectedTargetKind::Doctest,
                        name: ln.to_string(),
                    })
                });
            if pruned {
                graph.pruned_suite_ids.push(format!("{pkg_name}::doctest"));
            } else {
                kept_doctests.push(dt);
            }
        }
        graph.doctests = kept_doctests;
    }
    plan.graph = graph;
    if plan.args.single_bin {
        let bins = plan.root_bins();
        match bins.len() {
            0 => {
                return Err(Error::operational(
                    "exec.no_bin",
                    "no binary target found in the selected package(s); pass -p <pkg> or --bin <name>",
                ));
            }
            1 => {}
            _ => {
                let names: Vec<String> = bins
                    .iter()
                    .map(|b| format!("{}:{}", b.package, b.name))
                    .collect();
                return Err(Error::operational(
                    "exec.ambiguous_bin",
                    format!(
                        "multiple binary targets match ({}); pass -p <pkg> and/or --bin <name>",
                        names.join(", ")
                    ),
                ));
            }
        }
    }
    for (id, u) in plan.graph.units.iter().enumerate() {
        if u.key.target != graph::Target::Lib {
            continue;
        }
        let pkg = &plan.graph.packages[u.key.pkg];
        let Some(lib) = &pkg.manifest.lib else {
            continue;
        };
        let effective = plan.graph.effective_crate_types(id);
        let unsupported = if lib.proc_macro || effective.iter().any(|ty| ty == "proc-macro") {
            !lib.proc_macro || effective.as_slice() != ["proc-macro"]
        } else if u.root {
            effective.is_empty()
                || effective
                    .iter()
                    .any(|ty| !matches!(ty.as_str(), "lib" | "rlib" | "cdylib" | "staticlib"))
        } else {
            rustc_args::rust_linkable_crate_type(&effective).is_none()
        };
        if unsupported {
            return Err(refuse(
                "conformance.target_kind",
                format!("`{}` builds crate-type {effective:?}", pkg.manifest.name),
            ));
        }
    }
    Ok(())
}

/// `rustc --print=sysroot --print=cfg [--target <triple>]`, cached per
/// toolchain and target with `debug_assertions` removed (it is profile
/// dependent).
pub(crate) fn probe_cfg(
    host: &Host<'_>,
    home: &Home,
    toolchain: &xqua_eco_rust::toolchain::ResolvedToolchain,
    cwd: &Path,
    triple: Option<&str>,
) -> Result<(Vec<Cfg>, PathBuf)> {
    let effective = triple.unwrap_or(HOST_TRIPLE);
    let cache = home
        .path("build/engine/cfg")
        .join(format!("{}-{effective}.txt", toolchain.identity.id));
    let text = match host.fs.read(&cache) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(_) => {
            let mut cmd = std::process::Command::new(&toolchain.rustc);
            cmd.args(["--print=sysroot", "--print=cfg"]);
            if let Some(target) = triple {
                cmd.args(["--target", target]);
            }
            cmd.env_clear()
                .envs(default_env(&BTreeMap::new()))
                .current_dir(cwd);
            let output = xqua_os::spawn_probe(&mut cmd)
                .map_err(|e| Error::from_io("engine.rustc_cfg", e))?;
            if !output.status.success() {
                if triple.is_some() {
                    return Err(Error::operational(
                        "toolchain.target_missing",
                        format!(
                            "rustc --target {effective} failed: {}",
                            String::from_utf8_lossy(&output.stderr).trim()
                        ),
                    ));
                }
                return Err(Error::operational(
                    "engine.rustc_cfg",
                    format!(
                        "rustc --print=cfg failed: {}",
                        String::from_utf8_lossy(&output.stderr)
                    ),
                ));
            }
            let text = String::from_utf8_lossy(&output.stdout).into_owned();
            let _ = host.fs.create_dir_all(cache.parent().unwrap_or(&cache));
            let _ = replace_unsynced(host.fs, &home.cas_tmp(), &cache, text.as_bytes());
            text
        }
    };
    let mut lines = text.lines();
    let sysroot = PathBuf::from(lines.next().unwrap_or_default());
    let rest: Vec<&str> = lines.collect();
    let cfgs = parse_cfg_list(&rest.join("\n"))?
        .into_iter()
        .filter(|cfg| !matches!(cfg, Cfg::Name(name) if name == "debug_assertions"))
        .collect();
    Ok((cfgs, sysroot))
}

/// Re-probe `rustc --print=sysroot --print=cfg [--target <triple>] <rustflags...>`,
/// parsing and validating `parse_cfg_list` BEFORE caching to disk.
pub(crate) fn probe_cfg_with_flags(
    host: &Host<'_>,
    home: &Home,
    toolchain: &xqua_eco_rust::toolchain::ResolvedToolchain,
    cwd: &Path,
    triple: Option<&str>,
    rustflags: &[String],
) -> Result<Vec<Cfg>> {
    let effective = triple.unwrap_or(HOST_TRIPLE);
    let canon = keys::canon(&rustflags);
    let flags_hash16 = hex_trunc(&hash("xqua/cfg-probe/v1", &[&canon]), 8);
    let cache = home.path("build/engine/cfg").join(format!(
        "{}-{effective}-{flags_hash16}.txt",
        toolchain.identity.id
    ));
    let parse_text = |text: &str| -> Result<Vec<Cfg>> {
        let mut lines = text.lines();
        let _sysroot = lines.next().ok_or_else(|| {
            Error::operational(
                "conformance.rustflags_refused",
                "rustc --print=cfg produced empty output with rustflags",
            )
        })?;
        let rest: Vec<&str> = lines.collect();
        let cfgs = parse_cfg_list(&rest.join("\n")).map_err(|err| {
            Error::operational(
                "conformance.rustflags_refused",
                format!("rustc --print=cfg produced invalid cfg output with rustflags: {err}"),
            )
        })?;
        Ok(cfgs
            .into_iter()
            .filter(|cfg| !matches!(cfg, Cfg::Name(name) if name == "debug_assertions"))
            .collect())
    };
    if let Ok(bytes) = host.fs.read(&cache) {
        let text = String::from_utf8_lossy(&bytes);
        if let Ok(cfgs) = parse_text(&text) {
            return Ok(cfgs);
        }
    }
    let mut cmd = std::process::Command::new(&toolchain.rustc);
    cmd.args(["--print=sysroot", "--print=cfg"]);
    if let Some(target) = triple {
        cmd.args(["--target", target]);
    }
    cmd.args(rustflags);
    cmd.env_clear()
        .envs(default_env(&BTreeMap::new()))
        .current_dir(cwd);
    let output =
        xqua_os::spawn_probe(&mut cmd).map_err(|e| Error::from_io("engine.rustc_cfg", e))?;
    if !output.status.success() {
        return Err(Error::operational(
            "conformance.rustflags_refused",
            format!(
                "rustc --print=cfg failed with rustflags: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let cfgs = parse_text(&text)?;
    let _ = host.fs.create_dir_all(cache.parent().unwrap_or(&cache));
    let _ = replace_unsynced(host.fs, &home.cas_tmp(), &cache, text.as_bytes());
    Ok(cfgs)
}

/// Fail closed when `<sysroot>/lib/rustlib/<target>/lib` has no `.rlib`
/// (installed `rust-std` target component), even on a cfg-cache hit.
fn verify_target_std(host: &Host<'_>, sysroot: &Path, target: &str) -> Result<()> {
    let lib_dir = sysroot.join("lib/rustlib").join(target).join("lib");
    let has_rlib = host.fs.read_dir(&lib_dir).ok().is_some_and(|entries| {
        entries
            .iter()
            .any(|entry| !entry.is_dir && entry.name.ends_with(".rlib"))
    });
    if !has_rlib {
        return Err(Error::operational(
            "toolchain.target_missing",
            format!(
                "rust-std for target `{target}` is missing at {}; install it with `rustup target add {target}`",
                lib_dir.display()
            ),
        ));
    }
    Ok(())
}

/// Names rustc reads from its environment without recording them as
/// dep-info `env-dep` lines. `RUSTC_BOOTSTRAP` and
/// `RUSTC_FORCE_RUSTC_VERSION` change the rlib; `RUSTC_LOG` changes only
/// stderr; `RUSTC_ICE` and `SOURCE_DATE_EPOCH` changed nothing on probe.
/// On macOS, `SDKROOT`, `DEVELOPER_DIR`, and Apple deployment target vars
/// affect Apple toolchain and linker selection. All are keyed, so no
/// forwarded name can change an output unseen.
fn rustc_reads(name: &str) -> bool {
    let matches_name = |key: &str| {
        key.starts_with("RUSTC_")
            || key == "SOURCE_DATE_EPOCH"
            || (cfg!(target_os = "macos")
                && matches!(
                    key,
                    "SDKROOT"
                        | "DEVELOPER_DIR"
                        | "MACOSX_DEPLOYMENT_TARGET"
                        | "IPHONEOS_DEPLOYMENT_TARGET"
                        | "TVOS_DEPLOYMENT_TARGET"
                        | "WATCHOS_DEPLOYMENT_TARGET"
                        | "XROS_DEPLOYMENT_TARGET"
                ))
    };
    if cfg!(windows) {
        matches_name(&name.to_ascii_uppercase())
    } else {
        matches_name(name)
    }
}

fn check_clippy_env(env: &BTreeMap<String, String>) -> Result<()> {
    for name in env.keys() {
        let key: std::borrow::Cow<'_, str> = if cfg!(windows) {
            std::borrow::Cow::Owned(name.to_ascii_uppercase())
        } else {
            std::borrow::Cow::Borrowed(name.as_str())
        };
        if key.starts_with("CLIPPY_") && key != "CLIPPY_TERMINAL_WIDTH" {
            return Err(refuse(
                "conformance.config_refused",
                format!("{name} is set; the native engine does not apply it"),
            ));
        }
    }
    Ok(())
}

fn check_rustc_override_env(env: &BTreeMap<String, String>) -> Result<()> {
    for (name, value) in env {
        if value.is_empty() {
            continue;
        }
        let key: std::borrow::Cow<'_, str> = if cfg!(windows) {
            std::borrow::Cow::Owned(name.to_ascii_uppercase())
        } else {
            std::borrow::Cow::Borrowed(name.as_str())
        };
        if matches!(
            key.as_ref(),
            "RUSTC"
                | "RUSTDOC"
                | "RUSTC_WRAPPER"
                | "RUSTC_WORKSPACE_WRAPPER"
                | "CARGO_BUILD_RUSTC"
                | "CARGO_BUILD_RUSTC_WRAPPER"
                | "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"
                | "CARGO_BUILD_RUSTDOC"
        ) {
            return Err(refuse(
                "conformance.rustc_override",
                format!("{name} is set; the native engine does not apply it"),
            ));
        }
    }
    Ok(())
}

/// cargo 1.100.1's environment config that changes a build and that
/// the engine does not implement.
fn check_env(env: &BTreeMap<String, String>, mode: crate::Mode) -> Result<()> {
    check_rustc_override_env(env)?;
    if mode == crate::Mode::Clippy {
        check_clippy_env(env)?;
    }
    for (name, value) in env {
        if value.is_empty() {
            continue;
        }
        let key: std::borrow::Cow<'_, str> = if cfg!(windows) {
            std::borrow::Cow::Owned(name.to_ascii_uppercase())
        } else {
            std::borrow::Cow::Borrowed(name.as_str())
        };
        if key.starts_with("CARGO_PROFILE_")
            || key == "CARGO_BUILD_TARGET"
            || (key == "CARGO_BUILD_WARNINGS" && value != "warn")
        {
            return Err(refuse(
                "conformance.config_refused",
                format!("{name} is set; the native engine does not apply it"),
            ));
        }
    }
    Ok(())
}

/// The links-override and engine-unsupported key refusals.
fn check_configs(inputs: &PlanInputs, triple: &str, cfgs: &[Cfg]) -> Result<()> {
    let applies = |name: &str| -> bool {
        Platform::parse(name).is_ok_and(|platform| platform.matches(triple, cfgs))
    };
    for config in &inputs.configs {
        if let Some(key) = config.engine_unsupported.first() {
            return Err(refuse(
                "conformance.config_refused",
                format!(
                    "{}: `{key}` is not applied by the native engine",
                    config.path.display()
                ),
            ));
        }
        for over in &config.links_overrides {
            if applies(&over.target) {
                return Err(refuse(
                    "conformance.config_refused",
                    format!(
                        "{}: a links override for `{}` is not supported",
                        config.path.display(),
                        over.links
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Applied `[env]` entries: an unforced entry yields to the forwarded
/// caller value when the caller has that name; `relative = true` joins
/// `base`. The cargo home config is the weakest; among the others deeper
/// config files win over shallower ones.
fn config_env(
    inputs: &PlanInputs,
    home_configs: &[ConfigFile],
    caller_env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let is_home = |config: &ConfigFile| home_configs.iter().any(|h| h.path == config.path);
    let mut configs: Vec<_> = inputs.configs.iter().collect();
    configs.sort_by_key(|config| (!is_home(config), config.path.components().count()));
    let mut out = BTreeMap::new();
    for config in configs {
        for entry in &config.env {
            let value = match xqua_os::env_get(caller_env, &entry.name) {
                Some(caller) => caller.to_string(),
                None if entry.relative => {
                    entry.base.join(&entry.value).to_string_lossy().into_owned()
                }
                None => entry.value.clone(),
            };
            xqua_os::env_upsert(&mut out, &entry.name, value);
        }
    }
    out
}

fn check_resolver(resolver: &Option<String>, packages: &[Package], root: &Path) -> Result<bool> {
    match resolver.as_deref() {
        Some("2" | "3") => Ok(false),
        Some("1") => Ok(true),
        Some(other) => Err(refuse(
            "conformance.resolver_unsupported",
            format!("resolver = \"{other}\" is not supported"),
        )),
        None => {
            let edition = packages
                .iter()
                .find(|pkg| pkg.member && pkg.manifest.dir == root)
                .map(|pkg| pkg.manifest.edition.as_str());
            Ok(!matches!(edition, Some("2021" | "2024")))
        }
    }
}

/// Every package reachable from the members through active host- or
/// target-matching edges, each manifest dependency mapped to exactly one lock
/// entry.
#[allow(clippy::too_many_arguments)]
fn load_packages(
    host: &Host<'_>,
    inputs: &PlanInputs,
    containment_ceiling: Option<&Path>,
    target_triple: &str,
    target_cfgs: &[Cfg],
    host_triple: &str,
    host_cfgs: &[Cfg],
    include_dev: bool,
    cached: Option<&BTreeMap<String, BuildManifest>>,
) -> Result<Vec<Package>> {
    let lock = &inputs.lock;
    let patch_paths = workspace_patch_paths(host, &inputs.workspace)?;
    let ws_root = canon_simplified(host, &inputs.workspace_root);
    let mut by_lock: BTreeMap<usize, usize> = BTreeMap::new();
    let mut packages: Vec<Package> = Vec::new();
    let mut lock_of: Vec<usize> = Vec::new();
    let mut queue: Vec<usize> = Vec::new();
    let mismatch = |why: String| refuse("conformance.lock_mismatch", why);
    let member_dirs: BTreeSet<PathBuf> = inputs
        .workspace
        .members
        .iter()
        .map(|member| canon_simplified(host, &member.dir))
        .collect();
    let mut ext_ws_manifests: BTreeMap<PathBuf, (PathBuf, PathBuf)> = BTreeMap::new();
    let mut load = |lidx: usize, path_dir: Option<&Path>| -> Result<Package> {
        let entry = &lock.packages[lidx];
        let (manifest, registry, source_text, member, ext_ws_root) = match &entry.source {
            None => {
                let dir = path_dir.ok_or_else(|| {
                    mismatch(format!(
                        "path package `{}` has no known directory",
                        entry.name
                    ))
                })?;
                let canon_dir = canon_simplified(host, dir);
                let is_member = member_dirs.contains(&canon_dir);
                let (manifest, ext_ws_root) = if is_member {
                    let manifest = build_manifest::parse_build_manifest_with_root(
                        host,
                        &canon_dir.join("Cargo.toml"),
                        Some(&inputs.workspace.manifest_path),
                    )?;
                    (manifest, None)
                } else {
                    let (ext_root, ext_manifest) = match ext_ws_manifests.get(&canon_dir) {
                        Some(pair) => pair.clone(),
                        None => {
                            let (raw_root, raw_manifest) =
                                xqua_eco_rust::manifest::discover_root_bounded(
                                    host,
                                    Some(&canon_dir),
                                    containment_ceiling,
                                )?;
                            let pair = (canon_simplified(host, &raw_root), raw_manifest);
                            ext_ws_manifests.insert(canon_dir.clone(), pair.clone());
                            pair
                        }
                    };
                    let manifest = build_manifest::parse_build_manifest_with_root(
                        host,
                        &canon_dir.join("Cargo.toml"),
                        Some(&ext_manifest),
                    )?;
                    (manifest, Some(ext_root))
                };
                let rel = if let Ok(rel) = canon_dir.strip_prefix(&ws_root) {
                    rel.to_string_lossy().into_owned()
                } else if let Some(rel) = build_manifest::relative_to(&ws_root, &canon_dir) {
                    rel.to_string_lossy().replace('\\', "/")
                } else {
                    canon_dir.to_string_lossy().into_owned()
                };
                (
                    manifest,
                    None,
                    format!("path:{rel}"),
                    is_member,
                    ext_ws_root,
                )
            }
            Some(LockSource::Registry { .. } | LockSource::Sparse { .. }) => {
                let krate = inputs.crates.of_package(entry)?;
                let key = format!("{}-{}", entry.name, entry.version);
                let manifest = if let Some(hit) = cached.and_then(|map| map.get(&key)) {
                    hit.clone()
                } else {
                    build_manifest::parse_build_manifest(
                        host,
                        &krate.pkg_dir.join("Cargo.toml"),
                        None,
                    )?
                };
                let source = entry
                    .source
                    .as_ref()
                    .map(|s| s.url().to_string())
                    .unwrap_or_default();
                (manifest, Some(RegistryPkg::new(krate)), source, false, None)
            }
            Some(LockSource::Git { .. }) => {
                return Err(refuse(
                    "conformance.git_dependency",
                    format!("`{}` is a git package", entry.name),
                ));
            }
        };
        let count = manifest.deps.len();
        Ok(Package {
            manifest,
            member,
            registry,
            ext_ws_root,
            dep_pkgs: vec![None; count],
            dep_platform_ok_target: vec![true; count],
            dep_platform_ok_host: vec![true; count],
            source_text,
        })
    };
    for member in &inputs.workspace.members {
        let lidx = lock
            .packages
            .iter()
            .position(|p| {
                p.name == member.name && p.source.is_none() && p.version == member.version
            })
            .ok_or_else(|| mismatch(format!("member `{}` is not in Cargo.lock", member.name)))?;
        let pkg = load(lidx, Some(&member.dir))?;
        by_lock.insert(lidx, packages.len());
        lock_of.push(lidx);
        queue.push(packages.len());
        packages.push(pkg);
    }
    while let Some(p) = queue.pop() {
        let lidx = lock_of[p];
        let lock_deps = &lock.packages[lidx].dependencies;
        for index in 0..packages[p].manifest.deps.len() {
            let entry = packages[p].manifest.deps[index].clone();
            let ok_target = entry
                .platform
                .as_ref()
                .is_none_or(|platform| platform.matches(target_triple, target_cfgs));
            let ok_host = if target_triple == host_triple && target_cfgs == host_cfgs {
                ok_target
            } else {
                entry
                    .platform
                    .as_ref()
                    .is_none_or(|platform| platform.matches(host_triple, host_cfgs))
            };
            packages[p].dep_platform_ok_target[index] = ok_target;
            packages[p].dep_platform_ok_host[index] = ok_host;
            let allow_dev = include_dev && packages[p].member;
            if (entry.kind == BuildDepKind::Dev && !allow_dev) || !(ok_target || ok_host) {
                continue;
            }
            let Some(dep_lidx) = match_lock_dep(
                lock,
                lock_deps,
                &packages[p].manifest.name,
                &entry,
                &patch_paths,
            )?
            else {
                continue;
            };
            let dep = match by_lock.get(&dep_lidx) {
                Some(&dep) => dep,
                None => {
                    let dep_pkg = &lock.packages[dep_lidx];
                    let patch_dir = patch_paths
                        .get(&(dep_pkg.name.clone(), dep_pkg.version.to_string()))
                        .map(PathBuf::as_path);
                    let pkg = load(dep_lidx, entry.path.as_deref().or(patch_dir))?;
                    let id = packages.len();
                    by_lock.insert(dep_lidx, id);
                    lock_of.push(dep_lidx);
                    queue.push(id);
                    packages.push(pkg);
                    id
                }
            };
            packages[p].dep_pkgs[index] = Some(dep);
        }
    }
    Ok(packages)
}

pub(crate) fn workspace_patch_paths(
    host: &Host<'_>,
    workspace: &xqua_eco_rust::Workspace,
) -> Result<BTreeMap<(String, String), PathBuf>> {
    let patch_dirs: BTreeSet<PathBuf> = workspace
        .patches
        .iter()
        .filter_map(|p| p.path.as_deref())
        .map(|p| canon_simplified(host, p))
        .collect();
    if patch_dirs.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut out = BTreeMap::new();
    for (pkg_dir, _, manifest) in xqua_eco_rust::manifest::path_closure_manifests(host, workspace)?
    {
        let canon_dir = canon_simplified(host, &pkg_dir);
        if patch_dirs.contains(&canon_dir)
            && let Some(name) = manifest.package_name
        {
            out.insert((name, manifest.package_version.to_string()), canon_dir);
        }
    }
    Ok(out)
}

pub(crate) fn match_lock_dep(
    lock: &xqua_eco_rust::CargoLock,
    lock_deps: &[xqua_eco_rust::PackageId],
    pkg_name: &str,
    entry: &xqua_eco_rust::build_manifest::BuildDep,
    patch_paths: &BTreeMap<(String, String), PathBuf>,
) -> Result<Option<usize>> {
    let mut candidates: Vec<usize> = lock_deps
        .iter()
        .filter(|id| id.name == entry.package)
        .filter_map(|id| {
            lock.packages.iter().position(|pkg| {
                pkg.name == id.name
                    && id
                        .version
                        .as_ref()
                        .is_none_or(|v| *v == pkg.version.to_string())
                    && id
                        .source
                        .as_ref()
                        .is_none_or(|s| Some(s) == pkg.source.as_ref())
            })
        })
        .collect();
    candidates.sort();
    candidates.dedup();
    if entry.path.is_some() {
        candidates.retain(|&c| lock.packages[c].source.is_none());
    } else {
        candidates.retain(|&c| {
            lock.packages[c].source.is_some()
                || patch_paths.contains_key(&(
                    lock.packages[c].name.clone(),
                    lock.packages[c].version.to_string(),
                ))
        });
    }
    if candidates.len() > 1
        && let Some(req) = &entry.version_req
    {
        candidates.retain(|&c| req.matches(&lock.packages[c].version));
    }
    if candidates.len() > 1
        && entry.path.is_none()
        && candidates
            .iter()
            .any(|&c| lock.packages[c].source.is_none())
    {
        candidates.retain(|&c| lock.packages[c].source.is_none());
    }
    match candidates.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(*one)),
        _ => Err(refuse(
            "conformance.lock_mismatch",
            format!(
                "`{pkg_name}` matches {} Cargo.lock entries for `{}`",
                candidates.len(),
                entry.package
            ),
        )),
    }
}

/// The note for a run without package flags that selects only the root package,
/// or a path dependency that `members` does not list, although the workspace has
/// more members. `default-members` are a choice of the project and get none.
fn left_out_note(
    host: &Host<'_>,
    packages: &[Package],
    args: &EngineArgs,
    selection: &[(usize, Request)],
    members: &[Member],
    ws_root: &Path,
    default_members: &Option<Vec<PathBuf>>,
) -> Option<String> {
    let [(only, _)] = selection else { return None };
    let only = &packages[*only].manifest;
    let others = packages.iter().filter(|pkg| pkg.member).count() - 1;
    let dir = canon_simplified(host, &only.dir);
    let is_default = default_members
        .iter()
        .flatten()
        .any(|default| canon_simplified(host, default) == dir);
    if is_default || args.workspace || !args.packages.is_empty() || others == 0 {
        return None;
    }
    let selected = if dir == ws_root {
        format!("the root package `{}`", only.name)
    } else if members.iter().any(|m| m.name == only.name && !m.listed) {
        format!(
            "`{}`, a path dependency that `members` does not list",
            only.name
        )
    } else {
        return None;
    };
    let plural = if others == 1 { "" } else { "s" };
    Some(format!(
        "note: selected only {selected}, not {others} other workspace member{plural}; use --workspace to select all"
    ))
}

/// cargo 1.97.1's package selection and feature requests.
fn select(
    host: &Host<'_>,
    packages: &[Package],
    args: &EngineArgs,
    cwd: &Path,
    ws_root: &Path,
    default_members: &Option<Vec<PathBuf>>,
) -> Result<Vec<(usize, Request)>> {
    if !args.excludes.is_empty() && !args.workspace {
        return Err(Error::usage(
            "build.exclude_requires_workspace",
            "--exclude can only be used together with --workspace",
        ));
    }
    let members: Vec<usize> = (0..packages.len())
        .filter(|&p| packages[p].member)
        .collect();
    let by_name = |name: &str| {
        members
            .iter()
            .copied()
            .find(|&p| packages[p].manifest.name == name)
    };
    let canon_cwd = canon_simplified(host, cwd);
    let cwd_member = members
        .iter()
        .copied()
        .filter(|&p| canon_cwd.starts_with(canon_simplified(host, &packages[p].manifest.dir)))
        .max_by_key(|&p| {
            canon_simplified(host, &packages[p].manifest.dir)
                .components()
                .count()
        });
    let root_package = members
        .iter()
        .copied()
        .find(|&p| canon_simplified(host, &packages[p].manifest.dir) == ws_root);
    let mut selected: Vec<usize> = if !args.packages.is_empty() {
        let mut out = Vec::new();
        for name in &args.packages {
            let pkg = by_name(name).ok_or_else(|| {
                refuse(
                    "conformance.argv_unsupported",
                    format!("-p {name}: the engine selects workspace members only"),
                )
            })?;
            if !out.contains(&pkg) {
                out.push(pkg);
            }
        }
        out
    } else if args.workspace {
        members.clone()
    } else if let Some(pkg) = cwd_member
        && cwd_member != root_package
    {
        vec![pkg]
    } else if let Some(defaults) = default_members {
        let canon_defaults: Vec<PathBuf> =
            defaults.iter().map(|d| canon_simplified(host, d)).collect();
        members
            .iter()
            .copied()
            .filter(|&p| {
                canon_defaults.contains(&canon_simplified(host, &packages[p].manifest.dir))
            })
            .collect()
    } else if let Some(pkg) = root_package {
        vec![pkg]
    } else {
        members.clone()
    };
    if !args.excludes.is_empty() {
        let exclude_set: BTreeSet<&str> = args.excludes.iter().map(String::as_str).collect();
        selected.retain(|&pkg| !exclude_set.contains(packages[pkg].manifest.name.as_str()));
        if selected.is_empty() {
            return Err(Error::usage(
                "build.no_packages_selected",
                "no workspace members remain after applying --exclude",
            ));
        }
    }
    let explicit_target = !args.packages.is_empty() || args.workspace || cwd_member.is_some();
    let mut requests: Vec<(usize, Request)> = selected
        .iter()
        .map(|&pkg| {
            (
                pkg,
                Request {
                    features: Vec::new(),
                    default: !args.no_default_features,
                    all: args.all_features,
                },
            )
        })
        .collect();
    // cargo 1.97.1 `members_with_features_new`: each selected member takes
    // a bare feature it declares, `dep/feat` when `dep` is one of its
    // dependencies, and `member/feat` as its own feature; a token no selected
    // member takes is unknown.
    for token in &args.features {
        let value = features::parse_feature(token);
        if matches!(value, FeatureValue::Feature(_)) && !explicit_target {
            return Err(refuse(
                "conformance.argv_unsupported",
                format!("--features {token} at a virtual workspace root needs pkg/feat"),
            ));
        }
        let mut found = false;
        for (pkg, request) in requests.iter_mut() {
            let manifest = &packages[*pkg].manifest;
            let declares = |name: &str| {
                manifest.features.contains_key(name)
                    || features::is_implicit_optional_feature(manifest, name)
            };
            let taken = match &value {
                FeatureValue::Feature(name) if declares(name) => Some(value.clone()),
                FeatureValue::DepFeature { dep, .. }
                    if manifest.deps.iter().any(|entry| &entry.name == dep) =>
                {
                    Some(value.clone())
                }
                FeatureValue::DepFeature { dep, feature, .. }
                    if *dep == manifest.name && declares(feature) =>
                {
                    Some(FeatureValue::Feature(feature.clone()))
                }
                FeatureValue::Dep(_) => Some(value.clone()),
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
                format!("none of the selected packages contains feature `{token}`"),
            ));
        }
    }
    if requests.is_empty() {
        return Err(refuse(
            "conformance.argv_unsupported",
            "no package selected",
        ));
    }
    Ok(requests)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{parse_engine_argv, testkit::Kit};

    fn args(text: &str) -> EngineArgs {
        let argv: Vec<String> = text.split_whitespace().map(str::to_string).collect();
        parse_engine_argv(&argv).unwrap().unwrap()
    }

    #[test]
    fn test_env_refusals() {
        let host = "x86_64-unknown-linux-gnu";
        let code_in = |mode: crate::Mode, name: &str, value: &str| {
            let env = BTreeMap::from([(name.to_string(), value.to_string())]);
            check_env(&env, mode).err().map(|error| error.code)
        };
        let code = |name: &str, value: &str| code_in(crate::Mode::Check, name, value);
        for (name, value, want) in [
            (
                "CARGO_PROFILE_DEV_OPT_LEVEL",
                "2",
                "conformance.config_refused",
            ),
            ("CARGO_BUILD_TARGET", host, "conformance.config_refused"),
            ("CARGO_BUILD_WARNINGS", "deny", "conformance.config_refused"),
            ("RUSTC", "/x/rustc", "conformance.rustc_override"),
            ("RUSTDOC", "/x/rustdoc", "conformance.rustc_override"),
            ("RUSTC_WRAPPER", "sccache", "conformance.rustc_override"),
            ("RUSTC_WORKSPACE_WRAPPER", "w", "conformance.rustc_override"),
            (
                "CARGO_BUILD_RUSTC",
                "/x/rustc",
                "conformance.rustc_override",
            ),
            (
                "CARGO_BUILD_RUSTC_WRAPPER",
                "w",
                "conformance.rustc_override",
            ),
            (
                "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
                "w",
                "conformance.rustc_override",
            ),
            (
                "CARGO_BUILD_RUSTDOC",
                "/x/rustdoc",
                "conformance.rustc_override",
            ),
        ] {
            assert_eq!(code(name, value).as_deref(), Some(want), "{name}");
        }
        for (name, value) in [
            ("RUSTFLAGS", "-Copt-level=1"),
            ("CARGO_ENCODED_RUSTFLAGS", "-Copt-level=1"),
            ("CARGO_BUILD_RUSTFLAGS", "-Copt-level=1"),
            (
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
                "-Copt-level=1",
            ),
            ("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER", "cc"),
            ("CARGO_BUILD_WARNINGS", "warn"),
            ("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER", "cc"),
            ("CARGO_TARGET_DIR", "/t"),
            ("CARGO_BUILD_JOBS", "4"),
            ("CARGO_INCREMENTAL", "0"),
            ("CARGO_PROFILE_DEV_OPT_LEVEL", ""),
            ("CLIPPY_ARGS", "-Dwarnings"),
            ("CLIPPY_CONF_DIR", "/etc"),
            ("CLIPPY_CONF_DIR", ""),
        ] {
            assert_eq!(code(name, value), None, "{name}");
        }
        // In Mode::Clippy, any present CLIPPY_* except CLIPPY_TERMINAL_WIDTH is
        // refused, including empty values (preventing CLIPPY_CONF_DIR="" from
        // reading ./clippy.toml in cwd).
        for (name, value) in [
            ("CLIPPY_ARGS", "-Dwarnings"),
            ("CLIPPY_ARGS", ""),
            ("CLIPPY_CONF_DIR", "/etc"),
            ("CLIPPY_CONF_DIR", ""),
            ("CLIPPY_DISABLE_DOCS_LINKS", "1"),
            ("CLIPPY_DISABLE_DOCS_LINKS", ""),
            ("CLIPPY_CUSTOM", "x"),
        ] {
            assert_eq!(
                code_in(crate::Mode::Clippy, name, value).as_deref(),
                Some("conformance.config_refused"),
                "{name}={value:?}"
            );
            for other in [
                crate::Mode::Check,
                crate::Mode::Build,
                crate::Mode::Test,
                crate::Mode::Bench,
                crate::Mode::Rustc,
            ] {
                assert_eq!(code_in(other, name, value), None, "{other:?} {name}");
            }
        }
        assert_eq!(
            code_in(crate::Mode::Clippy, "CLIPPY_TERMINAL_WIDTH", "120"),
            None
        );
        assert_eq!(
            code_in(crate::Mode::Clippy, "CLIPPY_TERMINAL_WIDTH", ""),
            None
        );
    }

    #[test]
    fn test_selection_rules() {
        let mut kit = Kit::new("selection");
        kit.pkg("a", true, "[features]\nx = []\n", &[])
            .pkg("b", true, "[features]\ny = []\n", &[])
            .pkg("c", true, "[dependencies]\nb = { path = \"../b\" }\n", &[])
            // An `exclude`d directory is loaded as a non-member.
            .pkg("excluded", false, "", &[]);
        let pkgs = kit.load();
        let root = kit.root.clone();
        let canon_root = canon_simplified(&Host::real(), &root);
        let names = |requests: &[(usize, Request)]| -> Vec<String> {
            requests
                .iter()
                .map(|(pkg, _)| pkgs[*pkg].manifest.name.clone())
                .collect()
        };
        let host = Host::real();
        let pick = |text: &str, cwd: &Path, defaults: &Option<Vec<PathBuf>>| {
            select(&host, &pkgs, &args(text), cwd, &canon_root, defaults)
        };
        // -p names members in order, once each.
        let picked = pick("xqua check -p b -p a -p b", &root, &None).unwrap();
        assert_eq!(names(&picked), ["b", "a"]);
        // -p of a non-member is refused.
        let error = pick("xqua check -p excluded", &root, &None).unwrap_err();
        assert_eq!(error.code, "conformance.argv_unsupported");
        // --workspace: every member, never an excluded package.
        assert_eq!(
            names(&pick("xqua check --workspace", &root, &None).unwrap()),
            ["a", "b", "c"]
        );
        // The member containing cwd wins over default-members.
        let defaults = Some(vec![root.join("a")]);
        let inside_b = root.join("b/src");
        assert_eq!(
            names(&pick("xqua check", &inside_b, &defaults).unwrap()),
            ["b"]
        );
        // At the root: default-members, else every member.
        assert_eq!(names(&pick("xqua check", &root, &defaults).unwrap()), ["a"]);
        assert_eq!(
            names(&pick("xqua check", &root, &None).unwrap()),
            ["a", "b", "c"]
        );
        // A cwd inside an excluded package selects no member from it.
        assert_eq!(
            names(&pick("xqua check", &root.join("excluded"), &None).unwrap()),
            ["a", "b", "c"]
        );
        // With a root package (`a` here): alone at the root and in directories
        // without a package, unless there are default-members. A member below
        // it and --workspace select as before.
        let ws_root = canon_simplified(&host, &root.join("a"));
        let at_root = |text: &str, cwd: &str, defaults: &Option<Vec<PathBuf>>| {
            names(
                &select(
                    &host,
                    &pkgs,
                    &args(text),
                    &root.join(cwd),
                    &ws_root,
                    defaults,
                )
                .unwrap(),
            )
        };
        assert_eq!(at_root("xqua check", "a", &None), ["a"]);
        assert_eq!(at_root("xqua check", "a/src", &None), ["a"]);
        assert_eq!(at_root("xqua check", "b", &None), ["b"]);
        assert_eq!(
            at_root("xqua check --workspace", "a", &None),
            ["a", "b", "c"]
        );
        let not_root = Some(vec![root.join("b"), root.join("c")]);
        assert_eq!(at_root("xqua check", "a", &not_root), ["b", "c"]);
        // Only the selection of the root package by that rule, or of a member
        // that is not listed, prints a note.
        let members: Vec<Member> = pkgs
            .iter()
            .filter(|pkg| pkg.member)
            .map(|pkg| Member {
                name: pkg.manifest.name.clone(),
                version: pkg.manifest.version.clone(),
                dir: pkg.manifest.dir.clone(),
                manifest_path: pkg.manifest.dir.join("Cargo.toml"),
                dependencies: Vec::new(),
                listed: pkg.manifest.name != "c",
            })
            .collect();
        let note = |text: &str, cwd: &str, defaults: &Option<Vec<PathBuf>>| {
            let args = args(text);
            let picked = select(&host, &pkgs, &args, &root.join(cwd), &ws_root, defaults).unwrap();
            left_out_note(&host, &pkgs, &args, &picked, &members, &ws_root, defaults)
        };
        assert_eq!(
            note("xqua check", "a", &None).unwrap(),
            "note: selected only the root package `a`, not 2 other workspace members; use --workspace to select all"
        );
        assert_eq!(note("xqua check", "b", &None), None);
        assert_eq!(
            note("xqua check", "c", &Some(vec![root.join("a")])).unwrap(),
            "note: selected only `c`, a path dependency that `members` does not list, not 2 other workspace members; use --workspace to select all"
        );
        assert_eq!(note("xqua check", "c", &Some(vec![root.join("c")])), None);
        assert_eq!(note("xqua check -p a", "a", &None), None);
        assert_eq!(note("xqua check --workspace", "a", &None), None);
        assert_eq!(
            note("xqua check", "a", &Some(vec![root.join("a")])),
            None,
            "default-members"
        );
        // Feature requests: a bare feature at a virtual root needs pkg/feat,
        // pkg/feat goes to that member, an explicit target takes it bare.
        let error = pick("xqua check --features x", &root, &None).unwrap_err();
        assert_eq!(error.code, "conformance.argv_unsupported");
        let picked = pick("xqua check --workspace --features b/y", &root, &None).unwrap();
        let b = picked
            .iter()
            .find(|(pkg, _)| pkgs[*pkg].manifest.name == "b")
            .unwrap();
        assert_eq!(b.1.features, [FeatureValue::Feature("y".into())]);
        let a = picked
            .iter()
            .find(|(pkg, _)| pkgs[*pkg].manifest.name == "a")
            .unwrap();
        assert!(a.1.features.is_empty());
        let picked = pick(
            "xqua check -p a --features x --no-default-features",
            &root,
            &None,
        )
        .unwrap();
        assert_eq!(picked[0].1.features, [FeatureValue::Feature("x".into())]);
        assert!(!picked[0].1.default);
        let error = pick("xqua check -p a --features nope", &root, &None).unwrap_err();
        assert_eq!(error.code, "build.feature_unknown");
        let error = pick("xqua check -p a --features b/y", &root, &None).unwrap_err();
        assert_eq!(
            error.code, "build.feature_unknown",
            "b is neither selected nor a dependency of a"
        );
        // `b/y` with `b` a dependency of the selected `c` goes to
        // `c` as a dependency feature, as in cargo.
        let picked = pick("xqua check -p c --features b/y", &root, &None).unwrap();
        assert_eq!(
            picked[0].1.features,
            [FeatureValue::DepFeature {
                dep: "b".into(),
                feature: "y".into(),
                weak: false,
            }]
        );
        // Selected and a dependency: `b` takes its own `y`, `c` the edge.
        let picked = pick("xqua check -p b -p c --features b/y", &root, &None).unwrap();
        assert_eq!(picked[0].1.features, [FeatureValue::Feature("y".into())]);
        assert_eq!(picked[1].1.features.len(), 1);

        // --workspace --exclude removes named members; unknown exclude names are ignored
        // when at least one member remains, and excluding every member returns build.no_packages_selected.
        assert_eq!(
            names(&pick("xqua check --workspace --exclude b", &root, &None).unwrap()),
            ["a", "c"]
        );
        assert_eq!(
            names(
                &pick(
                    "xqua check --workspace --exclude a --exclude=c --exclude nonexistent",
                    &root,
                    &None
                )
                .unwrap()
            ),
            ["b"]
        );
        let error = pick(
            "xqua check --workspace --exclude a --exclude b --exclude c",
            &root,
            &None,
        )
        .unwrap_err();
        assert_eq!(error.code, "build.no_packages_selected");
        let kept = pick("xqua check --workspace --exclude=excluded", &root, &None).unwrap();
        assert_eq!(names(&kept), ["a", "b", "c"]);
    }

    #[test]
    fn test_enginekey_for_workspace() {
        let dir = xqua_test_support::scratch("enginekey-subws");
        let sub_a = dir.join("crates/gpui");
        let sub_b = dir.join("crates/other");
        std::fs::create_dir_all(&sub_a).unwrap();
        std::fs::create_dir_all(&sub_b).unwrap();

        let host = Host::real();
        let root_key = enginekey("chk", "tc", "x86_64-unknown-linux-gnu", "flags");
        let same_key = enginekey_for_workspace(
            &host,
            "chk",
            "tc",
            "x86_64-unknown-linux-gnu",
            "flags",
            &dir,
            &dir.join("."),
        );
        assert_eq!(same_key, root_key);

        let gpui_key = enginekey_for_workspace(
            &host,
            "chk",
            "tc",
            "x86_64-unknown-linux-gnu",
            "flags",
            &dir,
            &sub_a,
        );
        let other_key = enginekey_for_workspace(
            &host,
            "chk",
            "tc",
            "x86_64-unknown-linux-gnu",
            "flags",
            &dir,
            &sub_b,
        );
        assert_ne!(gpui_key, root_key);
        assert_ne!(other_key, root_key);
        assert_ne!(gpui_key, other_key);
        assert_eq!(gpui_key.len(), 16);
    }

    #[test]
    fn test_policy_config_forwards_gate_mode_and_test_inputs() {
        let mut args = crate::parse_engine_argv(&["xqua".to_string(), "test".to_string()])
            .unwrap()
            .unwrap();
        args.set_gate_test_cache(GateTestCacheMode::VerifiedOrConfined);
        args.set_test_inputs(vec!["data/*.json".to_string()]);
        let cfg = Config::default();

        let gate_policy = TestPolicyConfig::resolve(&args, &cfg, Purpose::Gate);
        assert_eq!(
            gate_policy.gate_test_cache,
            GateTestCacheMode::VerifiedOrConfined
        );
        assert_eq!(gate_policy.test_inputs, ["data/*.json"]);
        assert_eq!(gate_policy.config.cache, xqua_home::TestCacheMode::Auto);

        let dev_policy = TestPolicyConfig::resolve(&args, &cfg, Purpose::Dev);
        assert_eq!(dev_policy.gate_test_cache, GateTestCacheMode::Off);
        assert_eq!(dev_policy.test_inputs, ["data/*.json"]);
    }

    #[test]
    fn test_resolve_dev_codegen_enforcement_and_synthetic_backend() {
        let host = Host::real();
        let tmp = std::env::temp_dir().join(format!("xqua-plan-cg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let backend_dir = tmp
            .join("lib")
            .join("rustlib")
            .join(HOST_TRIPLE)
            .join("codegen-backends");
        std::fs::create_dir_all(&backend_dir).unwrap();
        let dylib_name = if cfg!(windows) {
            "rustc_codegen_cranelift-1.dll"
        } else if cfg!(target_os = "macos") {
            "librustc_codegen_cranelift-1.dylib"
        } else {
            "librustc_codegen_cranelift-1.so"
        };
        std::fs::write(backend_dir.join(dylib_name), b"fake-cranelift").unwrap();

        let mut args = crate::parse_engine_argv(&["xqua".to_string(), "build".to_string()])
            .unwrap()
            .unwrap();
        let cfg = Config::default();

        // Explicit --dev-codegen cranelift forbidden in Gate, Prove, Release.
        args.set_dev_codegen(DevCodegen::Cranelift, true);
        let gate_err = resolve_dev_codegen(
            &host,
            &args,
            &cfg,
            Purpose::Gate,
            false,
            &tmp,
            "rustc 1.100.0-nightly",
            "nightly",
        )
        .unwrap_err();
        assert_eq!(gate_err.code, "gate.dev_codegen_forbidden");

        let rel_err = resolve_dev_codegen(
            &host,
            &args,
            &cfg,
            Purpose::Dev,
            true,
            &tmp,
            "rustc 1.100.0-nightly",
            "nightly",
        )
        .unwrap_err();
        assert_eq!(rel_err.code, "build.dev_codegen_forbidden");

        args.set_dev_codegen_prove();
        let prove_err = resolve_dev_codegen(
            &host,
            &args,
            &cfg,
            Purpose::Dev,
            false,
            &tmp,
            "rustc 1.100.0-nightly",
            "nightly",
        )
        .unwrap_err();
        assert_eq!(prove_err.code, "build.dev_codegen_forbidden");

        // Passive config (explicit=false) downgrades cleanly to llvm with why_llvm.
        let mut passive = crate::parse_engine_argv(&["xqua".to_string(), "build".to_string()])
            .unwrap()
            .unwrap();
        passive.set_dev_codegen(DevCodegen::Cranelift, false);
        let g = resolve_dev_codegen(
            &host,
            &passive,
            &cfg,
            Purpose::Gate,
            false,
            &tmp,
            "rustc 1.100.0-nightly",
            "nightly",
        )
        .unwrap();
        assert_eq!(g.active, DevCodegen::Llvm);
        assert_eq!(g.why_llvm, Some("gate"));

        // Stable toolchain -> build.codegen_backend_missing.
        let stable_err = resolve_dev_codegen(
            &host,
            &passive,
            &cfg,
            Purpose::Dev,
            false,
            &tmp,
            "rustc 1.100.0",
            "stable",
        )
        .unwrap_err();
        assert_eq!(stable_err.code, "build.codegen_backend_missing");

        // Nightly with dylib -> active Cranelift + backend_digest.
        let ok = resolve_dev_codegen(
            &host,
            &passive,
            &cfg,
            Purpose::Dev,
            false,
            &tmp,
            "rustc 1.100.0-nightly",
            "nightly",
        )
        .unwrap();
        assert_eq!(ok.active, DevCodegen::Cranelift);
        assert!(ok.backend_digest.is_some());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_policy_config_tightens_with_capability_profile() {
        let mut args = args("xqua test");
        let mut cfg = Config::default();
        cfg.test.network = Some(true);
        cfg.test.sandbox = Some(xqua_home::TestSandboxMode::Off);
        cfg.test.strict_ro_workspace = false;
        cfg.test.env_isolation = xqua_home::TestEnvIsolation::Inherit;
        cfg.test.env_allowlist = vec!["FOO".to_string()];

        args.set_capability_profile(Some(RuntimeCapabilityProfile {
            name: "pure".to_string(),
            allow_fs: false,
            allow_net: false,
            allow_clock: false,
            allow_env: false,
            allow_process: false,
            virtual_clock_ms: Some(1_700_000_000_000),
            env_overrides: BTreeMap::from([("TZ".to_string(), "UTC".to_string())]),
        }));
        let policy = TestPolicyConfig::resolve(&args, &cfg, Purpose::Dev);
        assert_eq!(policy.config.network, Some(false));
        assert_eq!(
            policy.config.sandbox,
            Some(xqua_home::TestSandboxMode::Auto)
        );
        assert!(policy.config.strict_ro_workspace);
        assert_eq!(
            policy.config.env_isolation,
            xqua_home::TestEnvIsolation::Strict
        );
        assert!(policy.config.env_allowlist.is_empty());

        // Require stays Require (tighten-only).
        cfg.test.sandbox = Some(xqua_home::TestSandboxMode::Require);
        let policy_req = TestPolicyConfig::resolve(&args, &cfg, Purpose::Dev);
        assert_eq!(
            policy_req.config.sandbox,
            Some(xqua_home::TestSandboxMode::Require)
        );
    }
}
