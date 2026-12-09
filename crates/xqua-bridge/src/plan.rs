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

use crate::{BridgeArgs, BridgeContext, Purpose, Sub, argv::check_cargo_args, config::ConfigFile};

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
    /// `<root>/target`.
    pub target_dir: PathBuf,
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
    // 1. Nesting: refused before anything else, including any lock.
    if std::env::var_os(IN_ACTION_ENV).is_some() {
        return Err(Error::operational(
            "conformance.nested_bridge",
            format!(
                "{IN_ACTION_ENV} is set: a --via cargo bridge never runs inside another xqua action"
            ),
        ));
    }
    let inputs = plan_inputs(host, home, cas, ctx)?;

    // 6. Caller argv.
    let cargo_args = check_cargo_args(args.cargo_args())?;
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
    let rustflags = std::env::var("RUSTFLAGS").ok();
    let cargo_home = home.path("build/cargo-homes").join(&ctx.checkout_id);
    let buildkey = crate::buildkey(
        &ctx.checkout_id,
        &toolchain.identity.id,
        &target,
        &flags_digest,
    );
    let build_dir = home.path("build/cargo/dirs").join(&buildkey);
    let target_dir = ctx.root.join("target");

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
        _ => None,
    };
    env.insert("CARGO_HOME".to_string(), path_text(&cargo_home));
    env.insert("CARGO_TARGET_DIR".to_string(), path_text(&target_dir));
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
    /// 64 hex over `RUSTFLAGS` and every config file.
    pub flags_digest: String,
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
    let cwd = ctx.root.join(ctx.cwd_rel.as_str());

    // 2. Lock.
    let (workspace_root, manifest_path) =
        manifest::discover_root(host, Some(&cwd)).map_err(map_manifest_refusal)?;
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

    // 3. Workspace.
    let workspace = manifest::load_workspace(host, &manifest_path).map_err(map_manifest_refusal)?;
    workspace
        .validate_lock(host, &lock)
        .map_err(map_manifest_refusal)?;

    // 4. Path roots.
    check_path_roots(host, &ctx.root, &workspace)?;

    // 5. Config scan.
    let cargo_home = home.path("build/cargo-homes").join(&ctx.checkout_id);
    let configs = crate::config::scan(host, &cwd, &cargo_home)?;

    // 7. Toolchain.
    // A gate probes once per run; a dev run replays the last probe while the
    // toolchain files, environment, and binaries are unchanged.
    // With no toolchain file, the channel recorded in `xqua.lock` selects
    // the toolchain; the pin check below still holds it to that release.
    let pin = XquaLock::load(host, &workspace_root.join("xqua.lock"))?;
    let recorded = toolchain::recorded_channel(host, &ctx.root, pin.as_ref(), HOST_TRIPLE)?;
    let (toolchain, toolchain_probe) = match ctx.purpose {
        Purpose::Gate => (
            toolchain::resolve(
                host,
                &RealProbe,
                &ctx.root,
                recorded.as_deref(),
                HOST_TRIPLE,
            )?,
            ProbeSource::Probed,
        ),
        Purpose::Dev => toolchain_cache::resolve_cached(
            host,
            &RealProbe,
            &ctx.root,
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

    let rustflags = std::env::var("RUSTFLAGS").ok();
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
        flags_digest,
    })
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
        "manifest.patch_unsupported" => "conformance.patch",
        "manifest.replace_unsupported" | "lock.replace_unsupported" => "conformance.replace",
        "lock.registry_unsupported" => "conformance.alternate_registry",
        _ => return error,
    };
    Error::operational(
        code,
        format!("{} (refused with --via cargo)", error.message),
    )
}

/// The canonical workspace root must be the root or inside it, and every
/// member and path dependency directory must canonicalize inside the
/// canonical workspace root. A symlink that leaves the root is caught here.
fn check_path_roots(host: &Host<'_>, root: &Path, workspace: &Workspace) -> Result<()> {
    let canonical = |path: &Path| -> Result<PathBuf> {
        host.fs.canonicalize(path).map_err(|e| {
            Error::operational(
                "conformance.external_path_dependency",
                format!("{} cannot be resolved: {e}", path.display()),
            )
        })
    };
    let root = canonical(root)?;
    let ws_root = canonical(&workspace.root)?;
    if !ws_root.starts_with(&root) {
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
    let mut seen = BTreeSet::new();
    let mut stack: Vec<(String, PathBuf)> = Vec::new();
    for member in &workspace.members {
        let dir = canonical(&member.dir)?;
        if !dir.starts_with(&ws_root) {
            return Err(outside(&member.name, &dir));
        }
        for dep in &member.dependencies {
            if let Some(path) = &dep.path {
                stack.push((dep.package.clone(), path.clone()));
            }
        }
    }
    for (name, spec) in &workspace.workspace_dependencies {
        if let Some(path) = &spec.path {
            stack.push((name.clone(), workspace.root.join(path)));
        }
    }
    while let Some((name, path)) = stack.pop() {
        let dir = canonical(&path)?;
        if !dir.starts_with(&ws_root) {
            return Err(outside(&name, &dir));
        }
        if !seen.insert(dir.clone()) {
            continue;
        }
        let parsed = manifest::parse_manifest(
            host,
            &dir.join("Cargo.toml"),
            Some(&workspace.workspace_package),
            Some(&workspace.root),
            Some(&workspace.workspace_dependencies),
        )
        .map_err(map_manifest_refusal)?;
        for dep in &parsed.dependencies {
            if let Some(path) = &dep.path {
                stack.push((dep.package.clone(), path.clone()));
            }
        }
    }
    Ok(())
}
