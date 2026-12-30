//! Planning: every precondition and refusal before any lock or cargo process,
//! in the spec order: nesting, lock, workspace, path roots, config scan,
//! caller argv, toolchain, sources.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use xqua_build::{Budget, IN_ACTION_ENV, default_env};
use xqua_cas::Cas;
use xqua_eco_rust::{
    CargoLock, HOST_TRIPLE, LockSource,
    manifest::{self, Workspace},
    toolchain::{self, RealProbe, ResolvedToolchain, ToolchainSource},
    toolchain_cache::{self, ProbeEnv, ProbeSource},
    xqua_lock::XquaLock,
};
use xqua_fetch::LockedTree;
use xqua_home::Home;
use xqua_os::{Error, Host, Result};

use crate::{
    BridgeArgs, BridgeContext, Purpose, Sub,
    argv::check_cargo_args_for,
    config::ConfigFile,
    target_dir::{
        CargoHome, TargetDirEnv, TargetDirRequest, TargetDirSource, WithheldTargetDir,
        resolve_target_dir,
    },
};

/// Everything a bridge run needs, resolved and refused before any lock.
#[derive(Clone, Debug)]
pub struct Plan {
    /// The cargo subcommand.
    pub sub: Sub,
    /// The resolved context.
    pub ctx: BridgeContext,
    /// The Cargo workspace root.
    pub workspace_root: PathBuf,
    /// The resolved toolchain.
    pub toolchain: ResolvedToolchain,
    /// The target triple in the key and receipt.
    pub target: String,
    /// Every config file cargo would load, sorted by path.
    pub configs: Vec<ConfigFile>,
    /// The caller's `RUSTFLAGS`, when set.
    pub rustflags: Option<String>,
    /// 64 hex over `RUSTFLAGS` and every config file.
    pub flags_digest: String,
    /// 32 hex naming this checkout's build dir.
    pub buildkey: String,
    /// 32 hex over the exact `Cargo.lock` bytes.
    pub vendor_id: String,
    /// Fetched trees for every locked registry package.
    pub trees: Vec<LockedTree>,
    /// Names of path packages (lock packages with no source).
    pub path_packages: Vec<String>,
    /// `"<name> <version>"` to lock checksum for every registry package.
    pub packages: BTreeMap<String, String>,
    /// The full cargo argv, `cargo` first.
    pub cargo_argv: Vec<String>,
    /// The exact action environment.
    pub env: BTreeMap<String, String>,
    /// `<home>/build/cargo-homes/<checkout_id>`.
    pub cargo_home: PathBuf,
    /// `<home>/build/cargo/dirs/<buildkey>`.
    pub build_dir: PathBuf,
    /// `<home>/build/vendor/dirs/<vendor_id>`.
    pub vendor_dir: PathBuf,
    /// Resolved effective target directory.
    pub target_dir: PathBuf,
    /// How `target_dir` was resolved.
    pub target_dir_source: TargetDirSource,
    /// Set when no sandbox may open `target_dir` to the programs it runs.
    pub withheld_target_dir: Option<WithheldTargetDir>,
    /// `CARGO_BUILD_JOBS`.
    pub jobs: u32,
    /// True when `xqua.lock` has no pin for this host.
    pub unpinned: bool,
    /// The toolchain's own `cargo-clippy` for a clippy run.
    pub clippy: Option<ClippyTool>,
}

/// The `cargo-clippy` beside the resolved cargo, which a clippy run executes
/// because the toolchain bin dir leads `PATH`.
#[derive(Clone, Debug)]
pub struct ClippyTool {
    /// `<toolchain bin>/cargo-clippy`.
    pub path: PathBuf,
    /// BLAKE3 of the file under `xqua/tool/v1`.
    pub file_hash: String,
}

/// Plan one bridge run. Every refusal is exit 2 and happens before any lock.
pub fn plan(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    ctx: &BridgeContext,
    args: &BridgeArgs,
) -> Result<Plan> {
    let caller_cwd = ctx.root.join(ctx.cwd_rel.as_str());
    plan_with_cwd(host, home, cas, ctx, args, &caller_cwd)
}

/// Plan one bridge run with an explicit caller working directory (used for
/// relative `--target-dir` and `CARGO_TARGET_DIR` in Dev runs; ignored in
/// `Purpose::Gate`, which always anchors at `canon(ctx.root)`).
pub fn plan_with_cwd(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    ctx: &BridgeContext,
    args: &BridgeArgs,
    caller_cwd: &Path,
) -> Result<Plan> {
    // 1. Nesting: refused before anything else, including any lock.
    if std::env::var_os(IN_ACTION_ENV).is_some() {
        return Err(Error::operational(
            "conformance.nested_bridge",
            format!(
                "{IN_ACTION_ENV} is set: a --via cargo bridge never runs inside another xqua action"
            ),
        ));
    }
    let canon_ctx_root = canon_simplified(host, &ctx.root).map_err(|e| {
        Error::operational(
            "conformance.external_path_dependency",
            format!("{} cannot be resolved: {e}", ctx.root.display()),
        )
    })?;
    let effective_cwd = match ctx.purpose {
        Purpose::Gate => canon_ctx_root,
        Purpose::Dev => caller_cwd.to_path_buf(),
    };
    let inputs = plan_inputs_with_options(
        host,
        home,
        cas,
        ctx,
        None,
        &PlanOptions {
            manifest_path: None,
            path_policy: PathPolicy::strict_bridge(),
            caller_cwd: Some(effective_cwd.clone()),
        },
    )?;

    // 6. Caller argv.
    let cargo_args = check_cargo_args_for(args.sub(), args.cargo_args())?;
    let target = cargo_args
        .target
        .clone()
        .unwrap_or_else(|| HOST_TRIPLE.to_string());

    let PlanInputs {
        workspace_root,
        lock,
        toolchain,
        unpinned,
        trees,
        vendor_id,
        vendor_dir,
        flags_digest,
        configs,
        ..
    } = inputs;

    let mut caller_env = BTreeMap::new();
    if ctx.purpose == Purpose::Dev {
        for (name, value) in std::env::vars_os() {
            if let (Ok(name), Ok(value)) = (name.into_string(), value.into_string()) {
                xqua_os::env_upsert(&mut caller_env, &name, value);
            }
        }
    }
    // Empty in a gate, which never reads the user's cargo home.
    let user_cargo_home = CargoHome::from_env(&caller_env);
    let resolved_target = resolve_target_dir(
        host,
        &TargetDirRequest {
            cli_target_dir: cargo_args.target_dir.as_deref(),
            env: TargetDirEnv::for_purpose(ctx.purpose, &caller_env),
            configs: &configs,
            caller_cwd: &effective_cwd,
            workspace_root: &workspace_root,
            ctx_root: &ctx.root,
            home_root: home.root(),
            default_home: home.default_root(),
            cargo_home: user_cargo_home.as_ref(),
            policy: PathPolicy::strict_bridge(),
            in_session_or_gate: ctx.session.is_some() || ctx.purpose == Purpose::Gate,
        },
    )?;
    let target_dir = resolved_target.path().to_path_buf();
    let target_dir_source = resolved_target.source();
    let withheld_target_dir = resolved_target.withheld();

    let cargo_bin = toolchain.cargo.as_ref().ok_or_else(|| {
        Error::operational(
            "toolchain.component_missing",
            format!(
                "toolchain `{}` ({}) has no bin/cargo; `--via cargo` requires cargo",
                toolchain.channel,
                toolchain.rustc.display()
            ),
        )
    })?;
    let rustflags = effective_rustflags_with(ctx.purpose, |name| std::env::var(name).ok());
    let cargo_home = home.path("build/cargo-homes").join(&ctx.checkout_id);
    let buildkey = if ctx.purpose == Purpose::Gate {
        crate::gate_buildkey(
            &ctx.checkout_id,
            &toolchain.identity.id,
            &target,
            &flags_digest,
            args.sub().as_str(),
            &cargo_args.passed,
        )
    } else {
        crate::buildkey(
            &ctx.checkout_id,
            &toolchain.identity.id,
            &target,
            &flags_digest,
        )
    };
    let build_dir = home.path("build/cargo/dirs").join(&buildkey);

    let mut path_packages = BTreeSet::new();
    let mut packages = BTreeMap::new();
    for package in &lock.packages {
        match &package.source {
            None => {
                path_packages.insert(package.name.clone());
            }
            Some(LockSource::Registry { .. } | LockSource::Sparse { .. }) => {
                if let Some(checksum) = &package.checksum {
                    packages.insert(
                        format!("{} {}", package.name, package.version),
                        checksum.clone(),
                    );
                }
            }
            Some(LockSource::Git { .. }) => {}
        }
    }

    let config = home.config(host)?;
    let jobs = Budget::from_config(&config).max_jobs();
    let mut cargo_argv = vec![
        "cargo".to_string(),
        args.sub().as_str().to_string(),
        "--frozen".to_string(),
        "--config".to_string(),
        "source.crates-io.replace-with=\"xqua-vendor\"".to_string(),
        "--config".to_string(),
        format!(
            "source.xqua-vendor.directory={}",
            toml_edit::Value::from(vendor_dir.to_string_lossy().into_owned())
        ),
    ];
    cargo_argv.extend(cargo_args.passed);

    let mut env = default_env(&BTreeMap::new());
    let path_text = |path: &Path| path.to_string_lossy().into_owned();
    // The toolchain bin dir leads PATH, so cargo's external subcommands
    // (`cargo-clippy`) come from the resolved toolchain, never from whatever
    // the caller's PATH lists first.
    let bin = cargo_bin
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default();
    let caller_path = env.get("PATH").cloned().unwrap_or_default();
    let lead = path_text(&bin);
    env.insert(
        "PATH".to_string(),
        if caller_path.is_empty() {
            lead
        } else {
            format!("{lead}:{caller_path}")
        },
    );
    let clippy = match args.sub() {
        Sub::Clippy => {
            let path = bin.join("cargo-clippy");
            if host.fs.metadata(&path).is_err() {
                return Err(Error::operational(
                    "toolchain.component_missing",
                    format!(
                        "{} is missing; install clippy for this toolchain",
                        path.display()
                    ),
                ));
            }
            let file_hash = xqua_build::tool_at("cargo-clippy", &path, String::new())?.file_hash;
            Some(ClippyTool { path, file_hash })
        }
        Sub::Build | Sub::Check | Sub::Test | Sub::Rustc => None,
    };
    xqua_os::env_upsert(&mut env, "CARGO_HOME", path_text(&cargo_home));
    xqua_os::env_upsert(&mut env, "CARGO_TARGET_DIR", path_text(&target_dir));
    xqua_os::env_remove(&mut env, "CARGO_BUILD_TARGET_DIR");
    env.insert("CARGO_BUILD_BUILD_DIR".to_string(), path_text(&build_dir));
    env.insert("CARGO_NET_OFFLINE".to_string(), "true".to_string());
    env.insert("CARGO_BUILD_JOBS".to_string(), jobs.to_string());
    env.insert("CARGO".to_string(), path_text(cargo_bin));
    env.insert("RUSTC".to_string(), path_text(&toolchain.rustc));
    // The toolchain's own rustdoc, so doctests never go through a rustup
    // proxy that would resolve the workspace toolchain file again.
    let rustdoc = toolchain.rustc.with_file_name("rustdoc");
    if host.fs.metadata(&rustdoc).is_ok() {
        env.insert("RUSTDOC".to_string(), path_text(&rustdoc));
    }
    if toolchain.source == ToolchainSource::Rustup {
        env.insert("RUSTUP_TOOLCHAIN".to_string(), toolchain.channel.clone());
    }
    if let Some(flags) = &rustflags {
        env.insert("RUSTFLAGS".to_string(), flags.clone());
    }
    // Both wrapper names stay absent, never empty: an empty value suppresses a
    // config wrapper, which would hide a difference. Config wrappers are
    // refused in the scan.
    env.remove("RUSTC_WRAPPER");
    env.remove("RUSTC_WORKSPACE_WRAPPER");

    Ok(Plan {
        sub: args.sub(),
        ctx: ctx.clone(),
        workspace_root,
        toolchain,
        target,
        configs,
        rustflags,
        flags_digest,
        buildkey,
        vendor_id,
        trees,
        path_packages: path_packages.into_iter().collect(),
        packages,
        cargo_argv,
        env,
        cargo_home,
        build_dir,
        vendor_dir,
        target_dir,
        target_dir_source,
        withheld_target_dir,
        jobs,
        unpinned,
        clippy,
    })
}

/// What bridge planning resolves: the lock, the workspace,
/// path roots, the config scan, the toolchain, and fetched sources. Shared by
/// the bridge and the native engine; argv and nesting stay with each caller.
#[derive(Clone, Debug)]
pub struct PlanInputs {
    /// The Cargo workspace root.
    pub workspace_root: PathBuf,
    /// The parsed `Cargo.lock`.
    pub lock: CargoLock,
    /// Its exact bytes.
    pub lock_bytes: Vec<u8>,
    /// The loaded workspace.
    pub workspace: Workspace,
    /// Every config file cargo would load, sorted by path.
    pub configs: Vec<ConfigFile>,
    /// The resolved toolchain.
    pub toolchain: ResolvedToolchain,
    /// Whether the toolchain was probed or replayed from the dev cache.
    pub toolchain_probe: ProbeSource,
    /// True when `xqua.lock` has no pin for this host.
    pub unpinned: bool,
    /// Fetched trees for every locked registry package.
    pub trees: Vec<LockedTree>,
    /// 32 hex over the exact `Cargo.lock` bytes.
    pub vendor_id: String,
    /// `<home>/build/vendor/dirs/<vendor_id>`.
    pub vendor_dir: PathBuf,
    /// The per-crate directories the native engine compiles from.
    pub crates: crate::CrateSet,
    /// 64 hex over `RUSTFLAGS` and every config file.
    pub flags_digest: String,
    /// Canonical ceiling directory for bounded toolchain and `xqua.lock` discovery.
    pub toolchain_ceiling: PathBuf,
}

/// Path containment policy for workspace members and transitive path dependencies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum PathPolicy {
    /// `--via cargo` bridge: `ws_root <= ctx.root`; all members, `[workspace.dependencies]`
    /// paths, and transitive path deps MUST canonicalize inside `ws_root`.
    #[default]
    StrictWorkspace,
    /// Native engine inside an active session or declared gate: `--manifest-path`,
    /// `ws_root`, all members (also `<= ws_root`), `[workspace.dependencies]` paths,
    /// and all reachable transitive path deps MUST canonicalize inside `canon(ctx.root)`.
    ContainmentRoot,
    /// Native engine in standalone dev (`ctx.session.is_none() && ctx.purpose == Purpose::Dev`):
    /// all workspace members MUST canonicalize inside `canon(ws_root)`; reachable
    /// transitive path deps MAY canonicalize outside `ws_root` and `ctx.root` if each
    /// canonicalizes to an existing directory containing a regular `Cargo.toml`.
    AllowExternalDeps,
}

impl PathPolicy {
    /// Containment policy for the `--via cargo` bridge.
    pub const fn strict_bridge() -> Self {
        Self::StrictWorkspace
    }

    /// Canonical constructor making illegal native policy states unrepresentable:
    /// any active session or gate is unconditionally pinned to `ContainmentRoot`.
    pub fn for_native(ctx: &BridgeContext) -> Self {
        if ctx.session.is_some() || ctx.purpose == Purpose::Gate {
            Self::ContainmentRoot
        } else {
            Self::AllowExternalDeps
        }
    }
}

/// Caller options for [`plan_inputs_with_options`].
#[derive(Clone, Debug, Default)]
pub struct PlanOptions {
    /// Validated canonical path to an explicit `--manifest-path` `Cargo.toml`.
    pub manifest_path: Option<PathBuf>,
    /// Containment policy for workspace and transitive path dependencies.
    pub path_policy: PathPolicy,
    /// Actual caller working directory (used for relative `--target-dir` and
    /// `CARGO_TARGET_DIR` when `--manifest-path` anchors `ctx.cwd_rel` elsewhere).
    /// In `Purpose::Gate`, ignored (gates always anchor at `canon(ctx.root)`).
    pub caller_cwd: Option<PathBuf>,
}

/// Planning steps 2 to 5, 7, and 8: lock, workspace, path roots, config scan,
/// toolchain, sources. Every refusal is exit 2 and happens before any lock.
pub fn plan_inputs(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    ctx: &BridgeContext,
) -> Result<PlanInputs> {
    plan_inputs_with(host, home, cas, ctx, None)
}

/// [`plan_inputs`], optionally reusing a dev plan-cache hit for the lock and
/// the locked registry trees. `None` is the full read.
pub fn plan_inputs_with(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    ctx: &BridgeContext,
    reuse: Option<crate::plan_cache::PlanReuse>,
) -> Result<PlanInputs> {
    plan_inputs_with_options(host, home, cas, ctx, reuse, &PlanOptions::default())
}

fn canon_simplified(host: &Host<'_>, path: &Path) -> std::io::Result<PathBuf> {
    host.fs
        .canonicalize(path)
        .map(xqua_os::simplify_windows_verbatim)
}

fn load_xqua_lock_bounded(
    host: &Host<'_>,
    start: &Path,
    ceiling: &Path,
) -> Result<Option<XquaLock>> {
    let start_canon = canon_simplified(host, start).unwrap_or_else(|_| manifest::normalize(start));
    let ceil_canon =
        canon_simplified(host, ceiling).unwrap_or_else(|_| manifest::normalize(ceiling));
    if !start_canon.starts_with(&ceil_canon) {
        return XquaLock::load(host, &start_canon.join("xqua.lock"));
    }
    let mut cur = start_canon;
    loop {
        if let Some(lock) = XquaLock::load(host, &cur.join("xqua.lock"))? {
            return Ok(Some(lock));
        }
        if cur == ceil_canon || !cur.pop() {
            break;
        }
    }
    Ok(None)
}

/// [`plan_inputs_with`], parameterized by [`PlanOptions`] for `--manifest-path`
/// and path containment policies.
pub fn plan_inputs_with_options(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    ctx: &BridgeContext,
    reuse: Option<crate::plan_cache::PlanReuse>,
    options: &PlanOptions,
) -> Result<PlanInputs> {
    if options.path_policy == PathPolicy::StrictWorkspace && options.manifest_path.is_some() {
        return Err(Error::operational(
            "conformance.argv_refused",
            "`--manifest-path` is refused with --via cargo",
        ));
    }

    let canon_ctx_root = canon_simplified(host, &ctx.root).map_err(|e| {
        Error::operational(
            "conformance.external_path_dependency",
            format!("{} cannot be resolved: {e}", ctx.root.display()),
        )
    })?;

    let (discover_start, config_scan_dir) = if let Some(mp) = &options.manifest_path {
        let canon_mp = canon_simplified(host, mp).map_err(|e| {
            Error::operational(
                "conformance.external_path_dependency",
                format!("{} cannot be resolved: {e}", mp.display()),
            )
        })?;
        if options.path_policy == PathPolicy::ContainmentRoot
            && !canon_mp.starts_with(&canon_ctx_root)
        {
            return Err(Error::operational(
                "conformance.external_path_dependency",
                format!(
                    "manifest path {} is outside containment root {}",
                    canon_mp.display(),
                    canon_ctx_root.display()
                ),
            ));
        }
        let dir = canon_mp.parent().unwrap_or(&canon_mp).to_path_buf();
        (canon_mp, dir)
    } else {
        let cwd = ctx.root.join(ctx.cwd_rel.as_str());
        (cwd.clone(), cwd)
    };

    let containment_ceiling = if options.path_policy == PathPolicy::ContainmentRoot
        || (options.path_policy == PathPolicy::StrictWorkspace
            && (ctx.session.is_some() || ctx.purpose == Purpose::Gate))
    {
        Some(canon_ctx_root.as_path())
    } else {
        None
    };

    // 2. Discover root & load lock.
    let (raw_ws_root, _) =
        manifest::discover_root_bounded(host, Some(&discover_start), containment_ceiling)
            .map_err(map_manifest_refusal)?;
    let workspace_root = canon_simplified(host, &raw_ws_root).unwrap_or(raw_ws_root);
    let manifest_path = workspace_root.join("Cargo.toml");
    let lock_path = workspace_root.join("Cargo.lock");
    if host.fs.metadata(&lock_path).is_err() {
        return Err(Error::operational(
            "conformance.lock_missing",
            format!(
                "{} is missing; xqua builds only a locked workspace. \
                 Run `cargo generate-lockfile` to create it",
                lock_path.display()
            ),
        ));
    }
    let lock_bytes = host
        .fs
        .read(&lock_path)
        .map_err(|e| Error::from_io("lock.read", e))?;
    let (lock, reused_trees) = match reuse {
        Some(reuse) => (reuse.lock, Some(reuse.trees)),
        None => (
            CargoLock::parse(&lock_bytes).map_err(map_manifest_refusal)?,
            None,
        ),
    };

    // 3. Workspace & pre-lock path-root containment.
    let workspace = manifest::load_workspace_bounded(host, &manifest_path, true)
        .map_err(map_manifest_refusal)?;
    check_path_roots(
        host,
        &canon_ctx_root,
        &workspace,
        options.path_policy,
        containment_ceiling,
    )?;

    // 4. Validate Cargo.lock against the verified workspace closure.
    workspace
        .validate_lock(host, &lock)
        .map_err(map_manifest_refusal)?;

    // 5. Config scan.
    let cargo_home = home.path("build/cargo-homes").join(&ctx.checkout_id);
    let scan_home = match ctx.purpose {
        Purpose::Gate => None,
        Purpose::Dev => Some(cargo_home.as_path()),
    };
    let configs =
        crate::config::scan_bounded(host, &config_scan_dir, containment_ceiling, scan_home)?;

    // 7. Bounded toolchain & `xqua.lock` discovery.
    // A gate probes once per run; a dev run replays the last probe while the
    // toolchain files, environment, and binaries are unchanged.
    // With no toolchain file, the channel recorded in `xqua.lock` selects
    // the toolchain; the pin check below still holds it to that release.
    let toolchain_ceiling = match options.path_policy {
        PathPolicy::StrictWorkspace | PathPolicy::ContainmentRoot => canon_ctx_root,
        PathPolicy::AllowExternalDeps => {
            if let Some(git_root) = toolchain::find_git_root(host, &workspace_root) {
                canon_simplified(host, &git_root).unwrap_or(git_root)
            } else if workspace_root.starts_with(&canon_ctx_root) {
                canon_ctx_root
            } else {
                workspace_root.clone()
            }
        }
    };
    let toolchain_root =
        toolchain::discover_toolchain_dir(host, &workspace_root, &toolchain_ceiling);
    let pin = load_xqua_lock_bounded(host, &workspace_root, &toolchain_ceiling)?;
    let recorded = toolchain::recorded_channel(host, &toolchain_root, pin.as_ref(), HOST_TRIPLE)?;
    let (toolchain, toolchain_probe) = match ctx.purpose {
        Purpose::Gate => (
            toolchain::resolve(
                host,
                &RealProbe,
                &toolchain_root,
                recorded.as_deref(),
                HOST_TRIPLE,
            )?,
            ProbeSource::Probed,
        ),
        Purpose::Dev => toolchain_cache::resolve_cached(
            host,
            &RealProbe,
            &toolchain_root,
            recorded.as_deref(),
            HOST_TRIPLE,
            &ProbeEnv::from_process(),
            &home.path("toolchains/rust/probes"),
        )?,
    };
    let unpinned = match &pin {
        Some(lock) if lock.pin_for(&toolchain.identity.host).is_some() => {
            toolchain::check_locked(&toolchain, Some(lock))?;
            false
        }
        _ => true,
    };

    // 8. Sources.
    let trees = match reused_trees {
        Some(trees) => trees,
        None => xqua_fetch::locked_registry_trees(host, home, cas, &lock)?,
    };

    let rustflags = effective_rustflags_with(ctx.purpose, |name| std::env::var(name).ok());
    let digest_inputs: Vec<(String, String)> = configs
        .iter()
        .map(|config| {
            (
                config.path.to_string_lossy().into_owned(),
                config.sha256.clone(),
            )
        })
        .collect();
    let flags_digest = crate::flags_digest(rustflags.as_deref(), &digest_inputs);
    let vendor_id = crate::vendor_id(&lock_bytes);
    let vendor_dir = home.path("build/vendor/dirs").join(&vendor_id);
    let crates = crate::CrateSet::new(crate::crates_root(home), &trees)?;
    Ok(PlanInputs {
        workspace_root,
        lock,
        lock_bytes,
        workspace,
        configs,
        toolchain,
        toolchain_probe,
        unpinned,
        trees,
        vendor_id,
        vendor_dir,
        crates,
        flags_digest,
        toolchain_ceiling,
    })
}

pub(crate) fn effective_rustflags_with<F>(purpose: Purpose, lookup: F) -> Option<String>
where
    F: FnOnce(&str) -> Option<String>,
{
    match purpose {
        Purpose::Dev => lookup("RUSTFLAGS"),
        Purpose::Gate => None,
    }
}

impl Plan {
    /// True for a gate run.
    pub fn is_gate(&self) -> bool {
        self.ctx.purpose == Purpose::Gate
    }
}

/// Map the manifest and lockfile refusal codes onto the bridge's conformance codes. Other codes
/// pass through unchanged.
pub(crate) fn map_manifest_refusal(error: Error) -> Error {
    let code = match error.code.as_str() {
        "lock.git_source_unsupported" => "conformance.git_dependency",
        "manifest.patch_unsupported" | "manifest.patch_git_unsupported" => "conformance.patch",
        "manifest.replace_unsupported" | "lock.replace_unsupported" => "conformance.replace",
        "lock.registry_unsupported" => "conformance.alternate_registry",
        _ => return error,
    };
    Error::operational(
        code,
        format!("{} (refused with --via cargo)", error.message),
    )
}

type ExternalRootCache = BTreeMap<
    PathBuf,
    (
        BTreeMap<String, toml_edit::Value>,
        PathBuf,
        BTreeMap<String, manifest::DependencySpec>,
    ),
>;

/// Verify containment and valid `Cargo.toml` regular files for the workspace,
/// its members, and reachable transitive path dependencies according to `policy`.
pub(crate) fn check_path_roots(
    host: &Host<'_>,
    root: &Path,
    workspace: &Workspace,
    policy: PathPolicy,
    containment_ceiling: Option<&Path>,
) -> Result<()> {
    let canonical = |path: &Path| -> Result<PathBuf> {
        canon_simplified(host, path).map_err(|e| {
            Error::operational(
                "conformance.external_path_dependency",
                format!("{} cannot be resolved: {e}", path.display()),
            )
        })
    };
    let root = canonical(root)?;
    let ws_root = canonical(&workspace.root)?;
    if matches!(
        policy,
        PathPolicy::StrictWorkspace | PathPolicy::ContainmentRoot
    ) && !ws_root.starts_with(&root)
    {
        return Err(Error::operational(
            "conformance.external_path_dependency",
            format!(
                "the workspace root {} is outside {}",
                ws_root.display(),
                root.display()
            ),
        ));
    }
    let outside = |name: &str, dir: &Path| {
        Error::operational(
            "conformance.external_path_dependency",
            format!(
                "{name} at {} is outside the workspace root {}",
                dir.display(),
                ws_root.display()
            ),
        )
    };
    let mut member_canon_dirs = BTreeSet::new();
    let mut stack: Vec<(String, PathBuf)> = Vec::new();
    for member in &workspace.members {
        let dir = canonical(&member.dir)?;
        let member_mp = canonical(&member.manifest_path)?;
        if !dir.starts_with(&ws_root) || !member_mp.starts_with(&ws_root) {
            return Err(outside(&member.name, &dir));
        }
        member_canon_dirs.insert(dir);
        for dep in &member.dependencies {
            if let Some(path) = &dep.path {
                stack.push((dep.package.clone(), path.clone()));
            }
        }
    }
    if matches!(
        policy,
        PathPolicy::StrictWorkspace | PathPolicy::ContainmentRoot
    ) {
        for (name, spec) in &workspace.workspace_dependencies {
            if let Some(path) = &spec.path {
                stack.push((name.clone(), workspace.root.join(path)));
            }
        }
    }
    let mut seen = BTreeSet::new();
    let mut ext_roots: ExternalRootCache = BTreeMap::new();
    while let Some((name, path)) = stack.pop() {
        let dir = canonical(&path)?;
        let dir_meta = host.fs.metadata(&dir).map_err(|e| {
            Error::operational(
                "conformance.external_path_dependency",
                format!("{name} at {} cannot be read: {e}", dir.display()),
            )
        })?;
        if !dir_meta.is_dir {
            return Err(Error::operational(
                "conformance.external_path_dependency",
                format!("{name} at {} is not a directory", dir.display()),
            ));
        }
        let manifest_path = dir.join("Cargo.toml");
        let canon_mp = canonical(&manifest_path)?;
        if canon_mp.file_name() != Some(std::ffi::OsStr::new("Cargo.toml"))
            || !host.fs.is_regular_file(&canon_mp).map_err(|e| {
                Error::operational(
                    "conformance.external_path_dependency",
                    format!("{name} at {} cannot be checked: {e}", canon_mp.display()),
                )
            })?
        {
            return Err(Error::operational(
                "conformance.external_path_dependency",
                format!(
                    "{name} at {} does not have a regular Cargo.toml",
                    dir.display()
                ),
            ));
        }
        match policy {
            PathPolicy::StrictWorkspace => {
                if !dir.starts_with(&ws_root) || !canon_mp.starts_with(&ws_root) {
                    return Err(outside(&name, &dir));
                }
            }
            PathPolicy::ContainmentRoot => {
                if !dir.starts_with(&root) || !canon_mp.starts_with(&root) {
                    return Err(Error::operational(
                        "conformance.external_path_dependency",
                        format!(
                            "{name} at {} is outside containment root {}",
                            dir.display(),
                            root.display()
                        ),
                    ));
                }
            }
            PathPolicy::AllowExternalDeps => {}
        }
        if !seen.insert(dir.clone()) {
            continue;
        }
        let is_member = member_canon_dirs.contains(&dir);
        let parsed = if is_member {
            manifest::parse_manifest(
                host,
                &canon_mp,
                Some(&workspace.workspace_package),
                Some(&workspace.root),
                Some(&workspace.workspace_dependencies),
            )
            .map_err(map_manifest_refusal)?
        } else {
            let (ext_root_dir, ext_root_manifest) =
                manifest::discover_root_bounded(host, Some(&dir), containment_ceiling)
                    .map_err(map_manifest_refusal)?;
            let canon_ext_root_dir = canonical(&ext_root_dir)?;
            let canon_ext_root_mp = canonical(&ext_root_manifest)?;
            if canon_ext_root_dir == dir || canon_ext_root_mp == canon_mp {
                manifest::parse_manifest(host, &canon_mp, None, None, None)
                    .map_err(map_manifest_refusal)?
            } else {
                if !ext_roots.contains_key(&canon_ext_root_mp) {
                    let root_parsed =
                        manifest::parse_manifest(host, &canon_ext_root_mp, None, None, None)
                            .map_err(map_manifest_refusal)?;
                    ext_roots.insert(
                        canon_ext_root_mp.clone(),
                        (
                            root_parsed.workspace_package,
                            canon_ext_root_dir,
                            root_parsed.workspace_dependencies,
                        ),
                    );
                }
                let (ws_pkg, ws_dir, ws_deps) = &ext_roots[&canon_ext_root_mp];
                manifest::parse_manifest(host, &canon_mp, Some(ws_pkg), Some(ws_dir), Some(ws_deps))
                    .map_err(map_manifest_refusal)?
            }
        };
        for dep in &parsed.dependencies {
            if matches!(
                policy,
                PathPolicy::ContainmentRoot | PathPolicy::AllowExternalDeps
            ) && !is_member
                && dep.kind == manifest::DepKind::Dev
            {
                continue;
            }
            if let Some(path) = &dep.path {
                stack.push((dep.package.clone(), path.clone()));
            }
        }
    }
    Ok(())
}
