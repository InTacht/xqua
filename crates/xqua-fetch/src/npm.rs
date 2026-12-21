//! Hermetic npm registry CAS fetch and JS/TS toolchain materialization.
//!
//! Fetches pinned tarballs from `package-lock.json`, `pnpm-lock.yaml`, text
//! `bun.lock` (empty registry strings already resolved to
//! `https://registry.npmjs.org/<name>/-/<tarball>.tgz`), and `[[toolchain.js]]`
//! (`source = "npm"`) entries in `xqua.lock`, verifies strong W3C SRI digests
//! (`sha512` or `sha256`), extracts safely without ever executing lifecycle
//! scripts, publishes blobs and trees into [`Cas`], writes package records
//! under `<home>/registry/npm/records/<pkg_key>.json`, retains fetch roots
//! `fetch-npm-<root_id>`, and materializes read-only JS toolchains under
//! `<home>/toolchains/js/`.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};
use xqua_cas::{BlobKey, Cas, TreeHash, canonical_json, validate_tree_entry_path};
use xqua_eco_js::{
    JsToolchainSpec, JsWorkspace, NpmIntegrity, NpmIntegrityAlgo, NpmLockPackage, PackageLock,
    Packument, PackumentSource, check_js_lock_supported, discover_workspace, hash_tool_binary, ids,
    js_toolchain_dir, parse_sri_integrity, resolve_locked_js_tool, tsgo_npm_package_for_host,
};
use xqua_eco_rust::xqua_lock::XquaLock;
use xqua_home::{Home, NpmRegistryConfig};
use xqua_os::{Error, FileMode, Fs, Host, LockMode, Result, atomic_write, lock_with};

use crate::{
    cache::{CacheStore, sanitize_host},
    extract::{self, Limits},
    fetch::{
        FetchOptions, FetchProgress, FetchProgressCb, acquire_publish_gate, elapsed_ms,
        get_resource, insert_root_tree, read_root, write_root,
    },
    registry_url::{RegistryUrl, encode_segment, is_allowed_npm_host},
    transport::{self, NetworkConfig, Transport, UreqTransport},
};

/// Maximum packument metadata JSON payload size (`32 MiB`).
pub const MAX_NPM_PACKUMENT_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum npm tarball download size (`256 MiB`).
pub const MAX_NPM_TARBALL_BYTES: u64 = 256 * 1024 * 1024;

#[cfg(unix)]
const FILE_MODE_READONLY: u32 = 0o444;
#[cfg(unix)]
const FILE_MODE_EXEC: u32 = 0o555;
#[cfg(unix)]
const DIR_MODE_READONLY: u32 = 0o555;
#[cfg(unix)]
const DIR_MODE_WRITABLE: u32 = 0o755;

/// Summary of one `fetch_npm_and_js_tools` run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NpmFetchReport {
    /// Unique external npm tarballs (and npm-sourced JS toolchains) considered.
    pub packages: usize,
    /// Tarballs downloaded and extracted.
    pub downloaded: usize,
    /// Package records written.
    pub records: usize,
    /// CAS trees published.
    pub trees: usize,
    /// CAS blobs published.
    pub blobs: usize,
    /// Bytes of extracted files published.
    pub bytes: u64,
    /// JS toolchain directories materialized into `<home>/toolchains/js/`.
    pub toolchains_materialized: usize,
    /// True when any CAS object, record, toolchain directory, or fetch root changed.
    pub changed: bool,
    /// Fetch root id (without `fetch-npm-` prefix) when a lockfile root was retained.
    pub root: Option<String>,
    /// `package-lock.json` path when present.
    pub lock_path: Option<PathBuf>,
    /// `xqua.lock` path when present.
    pub xqua_lock_path: Option<PathBuf>,
    /// Worker bound accepted from `--jobs`.
    pub jobs: u32,
}

/// Metadata record persisted at `<home>/registry/npm/records/<pkg_key>.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NpmPackageRecord {
    /// Record schema version (`1`).
    pub v: u32,
    /// Canonical 64-hex `npm_package_key`.
    pub pkg_key: String,
    /// npm package name.
    pub name: String,
    /// Exact package version.
    pub version: String,
    /// Pinned W3C SRI integrity string.
    pub integrity: String,
    /// Canonical CAS tree hash (`64` hex).
    pub tree_hash: String,
    /// Declared `bin` map from `package-lock.json`.
    pub bin: BTreeMap<String, String>,
    /// Whether `package-lock.json` flagged `hasInstallScript` (never executed).
    pub has_install_script: bool,
}

/// Verified read-only CAS handle for one locked external npm package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockedNpmPackage {
    /// Canonical 64-hex `npm_package_key`.
    pub pkg_key: String,
    /// npm package name.
    pub name: String,
    /// Exact package version.
    pub version: String,
    /// Pinned W3C SRI integrity string.
    pub integrity: String,
    /// Verified CAS tree hash.
    pub tree: TreeHash,
    /// Declared `bin` map.
    pub bin: BTreeMap<String, String>,
    /// Whether `package-lock.json` flagged `hasInstallScript`.
    pub has_install_script: bool,
}

/// Path to `<home>/registry/npm/records/<pkg_key>.json`.
pub fn npm_record_path(home: &Home, pkg_key: &str) -> PathBuf {
    home.path("registry/npm/records")
        .join(format!("{pkg_key}.json"))
}

/// Compute the canonical 64-hex `npm_package_key` for an external package entry
/// in `package-lock.json`.
pub fn npm_package_record_key(default_registry: &str, package: &NpmLockPackage) -> Result<String> {
    let integrity = package.integrity.as_ref().ok_or_else(|| {
        Error::operational(
            "npm.integrity_missing",
            format!("{} {} is missing integrity", package.name, package.version),
        )
    })?;
    let registry_key = match package.resolved.as_deref() {
        Some(url_str) => registry_origin(&RegistryUrl::parse(url_str)?),
        None => registry_origin(&RegistryUrl::parse(default_registry)?),
    };
    Ok(ids::npm_package_key(
        &registry_key,
        &package.name,
        &package.version,
        &integrity.raw,
    ))
}

/// Verify and return an existing [`NpmPackageRecord`] if its record file, CAS
/// tree manifest, and every referenced CAS blob are present.
pub fn read_npm_record(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    pkg_key: &str,
    expected_name: &str,
    expected_version: &str,
    expected_integrity: &str,
) -> Result<Option<NpmPackageRecord>> {
    let path = npm_record_path(home, pkg_key);
    let bytes = match host.fs.read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Ok(None),
    };
    let record: NpmPackageRecord = match serde_json::from_slice(&bytes) {
        Ok(record) => record,
        Err(_) => return Ok(None),
    };
    if record.v != 1
        || record.pkg_key != pkg_key
        || record.name != expected_name
        || record.version != expected_version
        || record.integrity != expected_integrity
    {
        return Ok(None);
    }
    let tree = match TreeHash::parse(record.tree_hash.clone()) {
        Ok(tree) => tree,
        Err(_) => return Ok(None),
    };
    let manifest = match cas.get_tree(&tree) {
        Ok(manifest) => manifest,
        Err(_) => return Ok(None),
    };
    let value: Value = match serde_json::from_slice(&manifest) {
        Ok(value) => value,
        Err(_) => return Ok(None),
    };
    let Some(entries) = value.get("entries").and_then(Value::as_array) else {
        return Ok(None);
    };
    for entry in entries {
        let Some(blob) = entry.get("blob").and_then(Value::as_str) else {
            return Ok(None);
        };
        if !cas.key_exists(blob)? {
            return Ok(None);
        }
    }
    Ok(Some(record))
}

/// Read-only lookup of every external tarball in `lock`, keyed by `pkg_key`.
///
/// Fails closed with `registry.offline_miss` if any package record, CAS tree,
/// or blob is missing. Never contacts the network or acquires locks.
pub fn locked_npm_trees(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    lock: &PackageLock,
    default_registry: &str,
) -> Result<BTreeMap<String, LockedNpmPackage>> {
    let mut packages: Vec<&NpmLockPackage> = lock
        .packages
        .values()
        .filter(|pkg| pkg.is_external_tarball())
        .collect();
    packages.sort_by(|a, b| a.install_path.cmp(&b.install_path));

    let mut out = BTreeMap::new();
    for pkg in packages {
        let pkg_key = npm_package_record_key(default_registry, pkg)?;
        if out.contains_key(&pkg_key) {
            continue;
        }
        let integrity = pkg.integrity.as_ref().ok_or_else(|| {
            Error::operational(
                "npm.integrity_missing",
                format!("{} {} is missing integrity", pkg.name, pkg.version),
            )
        })?;
        let record = read_npm_record(
            host,
            home,
            cas,
            &pkg_key,
            &pkg.name,
            &pkg.version,
            &integrity.raw,
        )?
        .ok_or_else(|| {
            Error::operational(
                "registry.offline_miss",
                format!(
                    "{} {} is not fetched; run `xqua fetch`",
                    pkg.name, pkg.version
                ),
            )
        })?;
        let tree = TreeHash::parse(record.tree_hash)?;
        out.insert(
            pkg_key.clone(),
            LockedNpmPackage {
                pkg_key,
                name: record.name,
                version: record.version,
                integrity: record.integrity,
                tree,
                bin: record.bin,
                has_install_script: record.has_install_script,
            },
        );
    }
    Ok(out)
}

/// Fetch all external npm packages in `package-lock.json` and npm-sourced
/// `[[toolchain.js]]` tools in `xqua.lock` using the production TLS transport.
pub fn fetch_npm_and_js_tools(
    host: &Host<'_>,
    home: &Home,
    options: &FetchOptions,
    progress: Option<FetchProgressCb<'_>>,
) -> Result<NpmFetchReport> {
    let config = home.config(host)?;
    let mut net = NetworkConfig::from_config(&config);
    if options.offline {
        net.offline = true;
    }
    let transport: Arc<dyn Transport> = Arc::new(UreqTransport::new(&net));
    execute_npm_fetch(host, home, options, progress, &config, net, transport)
}

/// Same pipeline as [`fetch_npm_and_js_tools`] over an injected [`Transport`].
pub fn fetch_npm_and_js_tools_with_transport(
    host: &Host<'_>,
    home: &Home,
    options: &FetchOptions,
    progress: Option<FetchProgressCb<'_>>,
    transport: Arc<dyn Transport>,
) -> Result<NpmFetchReport> {
    let config = home.config(host)?;
    let mut net = NetworkConfig::from_config(&config);
    if options.offline {
        net.offline = true;
    }
    execute_npm_fetch(host, home, options, progress, &config, net, transport)
}

/// Resolve and materialize `tsgo` from the npm registry (`@typescript/typescript-*`)
/// into `<home>/toolchains/js/tsgo/<version>-<host>-<hash16>/` and retain its
/// CAS tree under `fetch-npm-<root_id>`.
///
/// Releases all `15/20/24/29/40/50/60` fetch locks before returning so the caller
/// may subsequently acquire rank-22 `state/xqua-lock.lock`.
#[allow(clippy::too_many_arguments)]
pub fn fetch_tsgo_from_npm(
    host: &Host<'_>,
    home: &Home,
    workspace_root: &Path,
    host_triple: &str,
    version: Option<&str>,
    registry: Option<&str>,
    offline: bool,
    refresh: bool,
    no_retain: bool,
) -> Result<JsToolchainSpec> {
    let config = home.config(host)?;
    let mut net = NetworkConfig::from_config(&config);
    if offline {
        net.offline = true;
    }
    let transport: Arc<dyn Transport> = Arc::new(UreqTransport::new(&net));
    fetch_tsgo_from_npm_with_transport(
        host,
        home,
        workspace_root,
        host_triple,
        version,
        registry,
        offline,
        refresh,
        no_retain,
        transport,
    )
}

/// Same pipeline as [`fetch_tsgo_from_npm`] over an injected [`Transport`].
#[allow(clippy::too_many_arguments)]
pub fn fetch_tsgo_from_npm_with_transport(
    host: &Host<'_>,
    home: &Home,
    workspace_root: &Path,
    host_triple: &str,
    version: Option<&str>,
    registry: Option<&str>,
    offline: bool,
    refresh: bool,
    no_retain: bool,
    transport: Arc<dyn Transport>,
) -> Result<JsToolchainSpec> {
    home.ensure_js_dirs(host)?;
    let config = home.config(host)?;
    let mut net = NetworkConfig::from_config(&config);
    if offline {
        net.offline = true;
    }
    let npm_cfg = &config.registry_npm;
    let reg_text = registry.unwrap_or(&npm_cfg.default_url);
    let reg_base = parse_and_check_npm_url(reg_text, &npm_cfg.allowed_hosts)?;
    let reg_origin = registry_origin(&reg_base);
    let (npm_package, rel_bin) = tsgo_npm_package_for_host(host_triple)?;

    let packument_bytes = fetch_packument(
        host,
        home,
        &net,
        npm_cfg,
        &transport,
        &reg_base,
        npm_package,
        refresh,
    )?;
    let packument: Value = serde_json::from_slice(&packument_bytes).map_err(|e| {
        Error::operational(
            "registry.malformed",
            format!("{npm_package} packument is invalid JSON: {e}"),
        )
    })?;
    let resolved_version = match version {
        Some(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => packument
            .get("dist-tags")
            .and_then(|dt| dt.get("latest"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                Error::operational(
                    "registry.malformed",
                    format!("{npm_package} packument missing dist-tags.latest"),
                )
            })?
            .to_string(),
    };
    let dist = packument_dist(&packument, npm_package, &resolved_version)?;
    let tarball_url = parse_and_check_npm_url(&dist.tarball, &npm_cfg.allowed_hosts)?;
    let integrity_raw = dist.integrity.ok_or_else(|| {
        Error::operational(
            "npm.integrity_missing",
            format!("{npm_package} {resolved_version} packument dist.integrity is missing"),
        )
    })?;
    let integrity = parse_sri_integrity(&integrity_raw)?;
    let pkg_key = ids::npm_package_key(&reg_origin, npm_package, &resolved_version, &integrity.raw);

    let root_id = root_id_for_path(host, &workspace_root.join("xqua.lock"))?;
    let root_path = home
        .path("state/roots")
        .join(format!("fetch-npm-{root_id}"));
    let root_lock_path = home
        .path("registry/locks/root")
        .join(format!("fetch-npm-{root_id}.lock"));

    let item = NpmPlanItem {
        pkg_key: pkg_key.clone(),
        registry_origin: reg_origin.clone(),
        packument_base: reg_base,
        name: npm_package.to_string(),
        version: resolved_version.clone(),
        resolved: Some(tarball_url.to_string()),
        integrity,
        bin: BTreeMap::new(),
        has_install_script: false,
    };
    let options = FetchOptions {
        manifest_path: Some(workspace_root.to_path_buf()),
        registry: registry.map(str::to_string),
        offline,
        refresh,
        jobs: None,
        no_retain,
    };
    let changed_flag = AtomicBool::new(false);
    let outcome = fetch_one_npm(
        host,
        home,
        &net,
        npm_cfg,
        &transport,
        &item,
        &options,
        &root_path,
        &root_lock_path,
        &changed_flag,
    )?;

    let cas = Cas::new(home, host);
    let tree = TreeHash::parse(outcome.tree)?;
    let binary_hash = materialize_and_hash_tsgo(
        host,
        home,
        &cas,
        &tree,
        host_triple,
        &resolved_version,
        rel_bin,
    )?;

    Ok(JsToolchainSpec {
        tool: "tsgo".to_string(),
        host: host_triple.to_string(),
        version: resolved_version,
        source: "npm".to_string(),
        binary_hash,
        npm_package: Some(npm_package.to_string()),
        integrity: Some(item.integrity.raw),
        registry: Some(reg_origin),
    })
}

fn execute_npm_fetch(
    host: &Host<'_>,
    home: &Home,
    options: &FetchOptions,
    on_progress: Option<FetchProgressCb<'_>>,
    config: &xqua_home::Config,
    net: NetworkConfig,
    transport: Arc<dyn Transport>,
) -> Result<NpmFetchReport> {
    home.ensure_js_dirs(host)?;
    let jobs = options.jobs.unwrap_or(config.jobs_cpu).clamp(1, 8);
    let npm_cfg = &config.registry_npm;
    let default_registry_text = options.registry.as_deref().unwrap_or(&npm_cfg.default_url);
    let default_base = parse_and_check_npm_url(default_registry_text, &npm_cfg.allowed_hosts)?;
    let default_origin = registry_origin(&default_base);

    let detected = discover_for_fetch(host, options.manifest_path.as_deref())?;
    check_js_lock_supported(&detected)?;

    let xqua_lock_path = detected.root.join("xqua.lock");
    let xqua_lock = XquaLock::load(host, &xqua_lock_path)?;
    let host_triple = xqua_eco_rust::HOST_TRIPLE;

    let mut npm_tool_specs: Vec<JsToolchainSpec> = Vec::new();
    if let Some(lock) = &xqua_lock {
        for pin in &lock.js_toolchains {
            if pin.source == "npm" && pin.host == host_triple {
                npm_tool_specs.push(JsToolchainSpec {
                    tool: pin.tool.clone(),
                    host: pin.host.clone(),
                    version: pin.version.clone(),
                    source: pin.source.clone(),
                    binary_hash: pin.binary_hash.clone(),
                    npm_package: pin.npm_package.clone(),
                    integrity: pin.integrity.clone(),
                    registry: pin.registry.clone(),
                });
            }
        }
    }

    let pkg_lock = match &detected.js_lock {
        Some(lock_path) => {
            let lock = PackageLock::load(host, lock_path)?;
            if detected.js_manifest.is_some() {
                let ws_root = detected
                    .js_manifest
                    .as_ref()
                    .and_then(|path| path.parent())
                    .unwrap_or(detected.root.as_path());
                let ws = JsWorkspace::load(host, ws_root)?;
                lock.validate_workspace(&ws)?;
            }
            Some(lock)
        }
        None => None,
    };

    if pkg_lock.is_none() && npm_tool_specs.is_empty() {
        return Ok(NpmFetchReport {
            jobs,
            lock_path: detected.js_lock,
            xqua_lock_path: xqua_lock.map(|_| xqua_lock_path),
            ..NpmFetchReport::default()
        });
    }

    let root_source_path = detected
        .js_lock
        .as_deref()
        .unwrap_or(xqua_lock_path.as_path());
    let root_id = root_id_for_path(host, root_source_path)?;
    let root_path = home
        .path("state/roots")
        .join(format!("fetch-npm-{root_id}"));
    let root_lock_path = home
        .path("registry/locks/root")
        .join(format!("fetch-npm-{root_id}.lock"));

    let mut plan_by_key: BTreeMap<String, NpmPlanItem> = BTreeMap::new();
    if let Some(lock) = &pkg_lock {
        for pkg in lock.packages.values() {
            if !pkg.is_external_tarball() {
                continue;
            }
            let integrity = pkg.integrity.clone().ok_or_else(|| {
                Error::operational(
                    "npm.integrity_missing",
                    format!("{} {} is missing integrity", pkg.name, pkg.version),
                )
            })?;
            let (reg_origin, packument_base, resolved_url) = match pkg.resolved.as_deref() {
                Some(raw_url) => {
                    let parsed = parse_and_check_npm_url(raw_url, &npm_cfg.allowed_hosts)?;
                    (
                        registry_origin(&parsed),
                        default_base.clone(),
                        Some(parsed.to_string()),
                    )
                }
                None => (default_origin.clone(), default_base.clone(), None),
            };
            let pkg_key =
                ids::npm_package_key(&reg_origin, &pkg.name, &pkg.version, &integrity.raw);
            plan_by_key.entry(pkg_key.clone()).or_insert(NpmPlanItem {
                pkg_key,
                registry_origin: reg_origin,
                packument_base,
                name: pkg.name.clone(),
                version: pkg.version.clone(),
                resolved: resolved_url,
                integrity,
                bin: pkg.bin.clone(),
                has_install_script: pkg.has_install_script,
            });
        }
    }

    let mut tool_plans: Vec<(JsToolchainSpec, String, &'static str)> = Vec::new();
    for spec in npm_tool_specs {
        if spec.tool != "tsgo" {
            return Err(Error::operational(
                "toolchain.not_installed",
                format!("unsupported npm-sourced js tool {:?}", spec.tool),
            ));
        }
        let (_, rel_bin) = tsgo_npm_package_for_host(&spec.host)?;
        let npm_pkg = spec.npm_package.as_deref().ok_or_else(|| {
            Error::operational(
                "xqua_lock.invalid",
                format!(
                    "[[toolchain.js]] {} ({}) is missing npm_package",
                    spec.tool, spec.host
                ),
            )
        })?;
        let integrity_raw = spec.integrity.as_deref().ok_or_else(|| {
            Error::operational(
                "npm.integrity_missing",
                format!(
                    "[[toolchain.js]] {} ({}) is missing integrity",
                    spec.tool, spec.host
                ),
            )
        })?;
        let integrity = parse_sri_integrity(integrity_raw)?;
        let key_registry_url = spec.registry.as_deref().unwrap_or(&npm_cfg.default_url);
        let key_reg_parsed = parse_and_check_npm_url(key_registry_url, &npm_cfg.allowed_hosts)?;
        let key_reg_origin = registry_origin(&key_reg_parsed);
        let fetch_base = match options.registry.as_deref() {
            Some(override_url) => parse_and_check_npm_url(override_url, &npm_cfg.allowed_hosts)?,
            None => key_reg_parsed,
        };
        let pkg_key = ids::npm_package_key(&key_reg_origin, npm_pkg, &spec.version, &integrity.raw);
        plan_by_key.entry(pkg_key.clone()).or_insert(NpmPlanItem {
            pkg_key: pkg_key.clone(),
            registry_origin: key_reg_origin,
            packument_base: fetch_base,
            name: npm_pkg.to_string(),
            version: spec.version.clone(),
            resolved: None,
            integrity,
            bin: BTreeMap::new(),
            has_install_script: false,
        });
        tool_plans.push((spec, pkg_key, rel_bin));
    }

    let cas = Cas::new(home, host);
    let mut desired_trees = BTreeSet::new();
    let mut work: Vec<NpmPlanItem> = Vec::new();
    let mut record_trees: BTreeMap<String, String> = BTreeMap::new();

    for item in plan_by_key.into_values() {
        match read_npm_record(
            host,
            home,
            &cas,
            &item.pkg_key,
            &item.name,
            &item.version,
            &item.integrity.raw,
        )? {
            Some(record) => {
                desired_trees.insert(record.tree_hash.clone());
                record_trees.insert(item.pkg_key.clone(), record.tree_hash);
            }
            None => work.push(item),
        }
    }

    if !work.is_empty() && net.offline {
        let missing = &work[0];
        return Err(Error::operational(
            "registry.offline_miss",
            format!(
                "{} {} is not a fetched npm package record",
                missing.name, missing.version
            ),
        ));
    }

    let total_packages = work.len() + record_trees.len();
    let mut report = NpmFetchReport {
        packages: total_packages,
        downloaded: 0,
        records: 0,
        trees: 0,
        blobs: 0,
        bytes: 0,
        toolchains_materialized: 0,
        changed: false,
        root: Some(root_id),
        lock_path: detected.js_lock,
        xqua_lock_path: xqua_lock.map(|_| xqua_lock_path),
        jobs,
    };

    let changed_flag = AtomicBool::new(false);
    let mut phase_start = None;
    if !work.is_empty() {
        let started = host.clock.mono_ns();
        phase_start = Some(started);
        let total = work.len();
        if let Some(cb) = on_progress {
            cb(FetchProgress {
                done: 0,
                total,
                crate_label: None,
                elapsed_ms: 0,
                finished: false,
            });
        }
        let next = AtomicUsize::new(0);
        let completed = AtomicUsize::new(0);
        let stop = AtomicBool::new(false);
        let workers = work.len().min(jobs as usize);
        let results: Vec<Result<Partial>> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for _ in 0..workers {
                handles.push(scope.spawn(|| {
                    let mut partial = Partial::default();
                    loop {
                        if stop.load(Ordering::SeqCst) {
                            break;
                        }
                        let index = next.fetch_add(1, Ordering::SeqCst);
                        let Some(item) = work.get(index) else {
                            break;
                        };
                        match fetch_one_npm(
                            host,
                            home,
                            &net,
                            npm_cfg,
                            &transport,
                            item,
                            options,
                            &root_path,
                            &root_lock_path,
                            &changed_flag,
                        ) {
                            Ok(outcome) => {
                                partial
                                    .pkg_trees
                                    .insert(item.pkg_key.clone(), outcome.tree.clone());
                                partial.merge(outcome);
                                if let Some(cb) = on_progress {
                                    let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
                                    let label = format!("{} {}", item.name, item.version);
                                    cb(FetchProgress {
                                        done,
                                        total,
                                        crate_label: Some(&label),
                                        elapsed_ms: elapsed_ms(host, started),
                                        finished: false,
                                    });
                                }
                            }
                            Err(error) => {
                                stop.store(true, Ordering::SeqCst);
                                return Err(error);
                            }
                        }
                    }
                    Ok(partial)
                }));
            }
            handles
                .into_iter()
                .map(|handle| handle.join().expect("npm fetch worker panicked"))
                .collect()
        });
        for result in results {
            let partial = result?;
            report.downloaded += partial.downloaded;
            report.records += partial.records;
            report.blobs += partial.blobs;
            report.bytes += partial.bytes;
            report.changed |= partial.changed;
            desired_trees.extend(partial.trees);
            record_trees.extend(partial.pkg_trees);
        }
    }

    for (spec, pkg_key, rel_bin) in &tool_plans {
        match resolve_locked_js_tool(host, home.root(), spec) {
            Ok(_) => {}
            Err(err) if err.code == "toolchain.not_installed" => {
                if net.offline {
                    return Err(Error::operational(
                        "registry.offline_miss",
                        format!(
                            "{} {} ({}) binary is not installed in toolchains/js",
                            spec.tool, spec.version, spec.host
                        ),
                    ));
                }
                let tree_str = record_trees.get(pkg_key).ok_or_else(|| {
                    Error::operational(
                        "registry.offline_miss",
                        format!("{} {} CAS tree was not published", spec.tool, spec.version),
                    )
                })?;
                let tree = TreeHash::parse(tree_str.clone())?;
                let dest_dir = js_toolchain_dir(home.root(), spec);
                materialize_cas_toolchain_tree(
                    host,
                    &cas,
                    &tree,
                    &dest_dir,
                    rel_bin,
                    &spec.binary_hash,
                    &spec.tool,
                )?;
                report.toolchains_materialized += 1;
                report.changed = true;
                changed_flag.store(true, Ordering::SeqCst);
            }
            Err(err) => return Err(err),
        }
    }

    let root_keys = read_root(host, &root_path)?;
    if !options.no_retain && desired_trees.iter().any(|tree| !root_keys.contains(tree)) {
        let _publish = acquire_publish_gate(host, home)?;
        let home = &home.renew_lock_deadline(host.clock.mono_ns());
        let _root_lock = lock_with(
            host.fs,
            &root_lock_path,
            LockMode::Exclusive,
            home.lock_deadline_ns(),
            host.clock,
        )?;
        let mut keys = read_root(host, &root_path)?;
        let mut changed_root = false;
        for tree in &desired_trees {
            if keys.contains(tree) {
                continue;
            }
            if !cas.key_exists(tree)? {
                return Err(Error::operational(
                    "cas.root_missing",
                    format!("{tree} is not in the store"),
                ));
            }
            if keys.insert(tree.clone()) {
                changed_root = true;
            }
        }
        if changed_root {
            write_root(host, home, &root_path, &keys)?;
            report.changed = true;
            changed_flag.store(true, Ordering::SeqCst);
        }
    }

    if let (Some(started), Some(cb)) = (phase_start, on_progress) {
        cb(FetchProgress {
            done: work.len(),
            total: work.len(),
            crate_label: None,
            elapsed_ms: elapsed_ms(host, started),
            finished: true,
        });
    }

    report.trees = report.records;
    Ok(report)
}

fn discover_for_fetch(
    host: &Host<'_>,
    manifest_path: Option<&Path>,
) -> Result<xqua_eco_js::DetectedWorkspace> {
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("eco.discover", e))?;
    match manifest_path {
        None => discover_workspace(host, &cwd, None, None),
        Some(path) => {
            let abs = if path.is_absolute() {
                path.to_path_buf()
            } else {
                cwd.join(path)
            };
            if host.fs.metadata(&abs).is_ok_and(|m| m.is_dir) {
                discover_workspace(host, &abs, None, None)
            } else if matches!(
                abs.file_name().and_then(|s| s.to_str()),
                Some(
                    "package-lock.json" | "pnpm-lock.yaml" | "bun.lock" | "yarn.lock" | "deno.lock"
                )
            ) {
                let parent = abs.parent().unwrap_or(&cwd);
                discover_workspace(host, parent, None, None)
            } else {
                let parent = abs.parent().unwrap_or(&cwd);
                discover_workspace(host, parent, None, Some(&abs))
            }
        }
    }
}

fn root_id_for_path(host: &Host<'_>, path: &Path) -> Result<String> {
    let canonical = match host.fs.canonicalize(path) {
        Ok(p) => p,
        Err(_) => match path.parent() {
            Some(parent) => {
                let canon_parent = host
                    .fs
                    .canonicalize(parent)
                    .unwrap_or_else(|_| parent.to_path_buf());
                match path.file_name() {
                    Some(name) => canon_parent.join(name),
                    None => path.to_path_buf(),
                }
            }
            None => path.to_path_buf(),
        },
    };
    let text = canonical
        .to_str()
        .ok_or_else(|| Error::operational("js.lock_invalid", "lock path is not valid UTF-8"))?;
    Ok(ids::lock_root_id(text))
}

fn parse_and_check_npm_url(raw: &str, allowed_hosts: &[String]) -> Result<RegistryUrl> {
    let url = RegistryUrl::parse(raw)?;
    if !is_allowed_npm_host(url.host(), allowed_hosts) {
        return Err(Error::operational(
            "registry.host_refused",
            format!("{raw}: host {} is not in allowed npm hosts", url.host()),
        ));
    }
    Ok(url)
}

fn registry_origin(url: &RegistryUrl) -> String {
    match url.port() {
        Some(port) => format!("{}://{}:{port}/", url.scheme(), url.host()),
        None => format!("{}://{}/", url.scheme(), url.host()),
    }
}

struct NpmPlanItem {
    pkg_key: String,
    registry_origin: String,
    packument_base: RegistryUrl,
    name: String,
    version: String,
    resolved: Option<String>,
    integrity: NpmIntegrity,
    bin: BTreeMap<String, String>,
    has_install_script: bool,
}

struct Outcome {
    tree: String,
    downloaded: usize,
    records: usize,
    blobs: usize,
    bytes: u64,
    changed: bool,
}

impl Outcome {
    fn hit(tree: String) -> Self {
        Self {
            tree,
            downloaded: 0,
            records: 0,
            blobs: 0,
            bytes: 0,
            changed: false,
        }
    }

    fn published(tree: String, blobs: usize, bytes: u64) -> Self {
        Self {
            tree,
            downloaded: 1,
            records: 1,
            blobs,
            bytes,
            changed: true,
        }
    }
}

#[derive(Default)]
struct Partial {
    downloaded: usize,
    records: usize,
    blobs: usize,
    bytes: u64,
    trees: Vec<String>,
    pkg_trees: BTreeMap<String, String>,
    changed: bool,
}

impl Partial {
    fn merge(&mut self, outcome: Outcome) {
        self.downloaded += outcome.downloaded;
        self.records += outcome.records;
        self.blobs += outcome.blobs;
        self.bytes += outcome.bytes;
        self.changed |= outcome.changed;
        self.trees.push(outcome.tree);
    }
}

struct NpmStagingGuard<'a> {
    fs: &'a dyn Fs,
    registry_tmp: PathBuf,
    cas_tmp: PathBuf,
    tmp_tgz: PathBuf,
    staging_dir: PathBuf,
}

impl Drop for NpmStagingGuard<'_> {
    fn drop(&mut self) {
        if self.tmp_tgz.parent() == Some(self.registry_tmp.as_path()) {
            let _ = self.fs.remove_file(&self.tmp_tgz);
        }
        if is_strict_child(&self.staging_dir, &self.cas_tmp) {
            let _ = self.fs.remove_dir_all(&self.staging_dir);
        }
    }
}

struct ToolchainStagingGuard<'a> {
    fs: &'a dyn Fs,
    parent: PathBuf,
    stage_dir: PathBuf,
}

impl Drop for ToolchainStagingGuard<'_> {
    fn drop(&mut self) {
        if is_strict_child(&self.stage_dir, &self.parent) {
            let _ = self.fs.remove_dir_all(&self.stage_dir);
        }
    }
}

fn is_strict_child(path: &Path, parent: &Path) -> bool {
    path != parent
        && path.starts_with(parent)
        && !path
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
}

#[allow(clippy::too_many_arguments)]
fn fetch_one_npm(
    host: &Host<'_>,
    home: &Home,
    net: &NetworkConfig,
    npm_cfg: &NpmRegistryConfig,
    transport: &Arc<dyn Transport>,
    item: &NpmPlanItem,
    options: &FetchOptions,
    root_path: &Path,
    root_lock_path: &Path,
    changed_flag: &AtomicBool,
) -> Result<Outcome> {
    let home = &home.renew_lock_deadline(host.clock.mono_ns());
    let cas = &Cas::new(home, host);
    let stem = ids::npm_lock_file_stem(&item.registry_origin, &item.name, &item.version);
    let crate_lock_path = home
        .path("registry/locks/crate")
        .join(format!("{stem}.lock"));

    // Rank 15: per-tarball fetch lock held across download, verification,
    // extraction, and publish window.
    let _crate = lock_with(
        host.fs,
        &crate_lock_path,
        LockMode::Exclusive,
        home.lock_deadline_ns(),
        host.clock,
    )?;

    if let Some(record) = read_npm_record(
        host,
        home,
        cas,
        &item.pkg_key,
        &item.name,
        &item.version,
        &item.integrity.raw,
    )? {
        return Ok(Outcome::hit(record.tree_hash));
    }

    let tarball_url = match item.resolved.as_deref() {
        Some(url) => parse_and_check_npm_url(url, &npm_cfg.allowed_hosts)?,
        None => {
            // Rank 24 acquired and immediately dropped inside `fetch_packument`.
            let packument_bytes = fetch_packument(
                host,
                home,
                net,
                npm_cfg,
                transport,
                &item.packument_base,
                &item.name,
                options.refresh,
            )?;
            let packument: Value = serde_json::from_slice(&packument_bytes).map_err(|e| {
                Error::operational(
                    "registry.malformed",
                    format!("{} packument is invalid JSON: {e}", item.name),
                )
            })?;
            let dist = packument_dist(&packument, &item.name, &item.version)?;
            parse_and_check_npm_url(&dist.tarball, &npm_cfg.allowed_hosts)?
        }
    };

    if net.offline {
        return Err(Error::operational(
            "registry.offline_miss",
            format!("{} {} is not in the npm cache", item.name, item.version),
        ));
    }

    let random =
        xqua_os::random_16_hex().map_err(|e| Error::operational("fetch.tmp", e.to_string()))?;
    let registry_tmp = home.path("registry/tmp");
    let cas_tmp = home.cas_tmp();
    let tmp_tgz = registry_tmp.join(format!("{random}.tgz"));
    let staging_dir = cas_tmp.join(format!("npm-{random}"));
    host.fs
        .create_dir_all(&registry_tmp)
        .map_err(|e| Error::from_io("npm.staging", e))?;
    host.fs
        .create_dir_all(&cas_tmp)
        .map_err(|e| Error::from_io("npm.staging", e))?;

    let guard = NpmStagingGuard {
        fs: host.fs,
        registry_tmp,
        cas_tmp,
        tmp_tgz: tmp_tgz.clone(),
        staging_dir: staging_dir.clone(),
    };

    // Stream tarball and verify pinned SRI digest BEFORE extraction.
    download_and_verify_npm_tarball(
        host,
        net,
        transport,
        &tarball_url,
        &tmp_tgz,
        &item.integrity,
    )?;

    let staged = {
        let file = host
            .fs
            .open_read(&tmp_tgz)
            .map_err(|e| Error::from_io("fetch.npm_open", e))?;
        let mut decoder = GzDecoder::new(file);
        extract::extract_npm_tarball(host, &mut decoder, &staging_dir, &Limits::default())?
    };

    // Publish gate: 20s -> 29s -> drop 20s, then CAS 50/60, record, 40x root.
    let _publish = if options.no_retain {
        None
    } else {
        Some(acquire_publish_gate(host, home)?)
    };
    let home = &home.renew_lock_deadline(host.clock.mono_ns());
    let cas = &Cas::new(home, host);
    if let Some(record) = read_npm_record(
        host,
        home,
        cas,
        &item.pkg_key,
        &item.name,
        &item.version,
        &item.integrity.raw,
    )? {
        if !options.no_retain {
            insert_root_tree(host, home, root_path, root_lock_path, &record.tree_hash)?;
        }
        return Ok(Outcome::hit(record.tree_hash));
    }

    changed_flag.store(true, Ordering::SeqCst);
    let (tree, blobs, bytes) = extract::publish(host, home, &staged)?;
    let record = NpmPackageRecord {
        v: 1,
        pkg_key: item.pkg_key.clone(),
        name: item.name.clone(),
        version: item.version.clone(),
        integrity: item.integrity.raw.clone(),
        tree_hash: tree.as_str().to_string(),
        bin: item.bin.clone(),
        has_install_script: item.has_install_script,
    };
    let record_bytes = canonical_json(&record)?;
    atomic_write(
        host.fs,
        &home.cas_tmp(),
        &npm_record_path(home, &item.pkg_key),
        &record_bytes,
        FileMode::Private,
    )
    .map_err(|e| Error::from_io("fetch.record_write", e))?;

    if !options.no_retain {
        insert_root_tree(host, home, root_path, root_lock_path, tree.as_str())?;
    }
    drop(_publish);
    drop(guard);

    Ok(Outcome::published(
        tree.as_str().to_string(),
        blobs.len(),
        bytes,
    ))
}

/// Reusable packument client implementing [`PackumentSource`] over `xqua-fetch`'s
/// cached npm metadata store and host allowlist.
pub struct NpmPackumentClient<'a> {
    host: &'a Host<'a>,
    home: &'a Home,
    net: NetworkConfig,
    npm_cfg: NpmRegistryConfig,
    transport: Arc<dyn Transport>,
    base: RegistryUrl,
    refresh: bool,
    cache: BTreeMap<String, Packument>,
}

impl<'a> NpmPackumentClient<'a> {
    /// Validate a resolved tarball URL against the configured npm host allowlist.
    pub fn check_url(&self, raw: &str) -> Result<()> {
        let _ = parse_and_check_npm_url(raw, &self.npm_cfg.allowed_hosts)?;
        Ok(())
    }
}

impl PackumentSource for NpmPackumentClient<'_> {
    fn get_packument(&mut self, name: &str) -> Result<Packument> {
        if let Some(cached) = self.cache.get(name) {
            return Ok(cached.clone());
        }
        let bytes = fetch_packument(
            self.host,
            self.home,
            &self.net,
            &self.npm_cfg,
            &self.transport,
            &self.base,
            name,
            self.refresh,
        )?;
        let parsed = Packument::parse(name, &bytes)?;
        self.cache.insert(name.to_string(), parsed.clone());
        Ok(parsed)
    }
}

/// Open an [`NpmPackumentClient`] backed by the default [`UreqTransport`].
pub fn open_npm_packument_client<'a>(
    host: &'a Host<'a>,
    home: &'a Home,
    registry: Option<&str>,
    offline: bool,
    refresh: bool,
) -> Result<NpmPackumentClient<'a>> {
    let config = home.config(host)?;
    let mut net = NetworkConfig::from_config(&config);
    if offline {
        net.offline = true;
    }
    let transport: Arc<dyn Transport> = Arc::new(UreqTransport::new(&net));
    open_npm_packument_client_with_transport(host, home, registry, offline, refresh, transport)
}

/// Open an [`NpmPackumentClient`] over an injected [`Transport`].
pub fn open_npm_packument_client_with_transport<'a>(
    host: &'a Host<'a>,
    home: &'a Home,
    registry: Option<&str>,
    offline: bool,
    refresh: bool,
    transport: Arc<dyn Transport>,
) -> Result<NpmPackumentClient<'a>> {
    home.ensure_js_dirs(host)?;
    let config = home.config(host)?;
    let mut net = NetworkConfig::from_config(&config);
    if offline {
        net.offline = true;
    }
    let npm_cfg = config.registry_npm.clone();
    let reg_text = registry.unwrap_or(&npm_cfg.default_url);
    let base = parse_and_check_npm_url(reg_text, &npm_cfg.allowed_hosts)?;
    Ok(NpmPackumentClient {
        host,
        home,
        net,
        npm_cfg,
        transport,
        base,
        refresh,
        cache: BTreeMap::new(),
    })
}

#[allow(clippy::too_many_arguments)]
fn fetch_packument(
    host: &Host<'_>,
    home: &Home,
    net: &NetworkConfig,
    npm_cfg: &NpmRegistryConfig,
    transport: &Arc<dyn Transport>,
    base: &RegistryUrl,
    pkg_name: &str,
    refresh: bool,
) -> Result<Vec<u8>> {
    let host_name = match base.port() {
        Some(port) => format!("{}:{port}", base.host()),
        None => base.host().to_string(),
    };
    let cache = CacheStore::new(home, host, &host_name);
    let encoded = encode_segment(pkg_name);
    let body_path = home
        .path("registry/npm")
        .join(sanitize_host(&host_name))
        .join(format!("{encoded}.json"));
    let url = base.join(&encoded)?;
    let lock_name = format!("{}.lock", sanitize_host(&host_name));
    get_resource(
        home,
        host,
        net,
        transport,
        &cache,
        &body_path,
        &url,
        npm_cfg.metadata_ttl_secs,
        refresh,
        MAX_NPM_PACKUMENT_BYTES,
        true,
        &lock_name,
    )
}

struct PackumentDist {
    tarball: String,
    integrity: Option<String>,
}

fn packument_dist(packument: &Value, name: &str, version: &str) -> Result<PackumentDist> {
    let dist = packument
        .get("versions")
        .and_then(|versions| versions.get(version))
        .and_then(|ver| ver.get("dist"))
        .ok_or_else(|| {
            Error::operational(
                "registry.malformed",
                format!("{name} {version}: missing versions[{version:?}].dist in packument"),
            )
        })?;
    let tarball = dist
        .get("tarball")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            Error::operational(
                "registry.malformed",
                format!("{name} {version}: missing dist.tarball in packument"),
            )
        })?
        .to_string();
    let integrity = dist
        .get("integrity")
        .and_then(Value::as_str)
        .map(str::to_string);
    Ok(PackumentDist { tarball, integrity })
}

enum SriHasher {
    Sha512(Sha512),
    Sha256(Sha256),
}

impl SriHasher {
    fn new(algo: NpmIntegrityAlgo) -> Self {
        match algo {
            NpmIntegrityAlgo::Sha512 => Self::Sha512(Sha512::new()),
            NpmIntegrityAlgo::Sha256 => Self::Sha256(Sha256::new()),
        }
    }

    fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha512(h) => h.update(bytes),
            Self::Sha256(h) => h.update(bytes),
        }
    }

    fn matches(self, expected: &[u8]) -> bool {
        match self {
            Self::Sha512(h) => h.finalize().as_slice() == expected,
            Self::Sha256(h) => h.finalize().as_slice() == expected,
        }
    }
}

fn download_and_verify_npm_tarball(
    host: &Host<'_>,
    net: &NetworkConfig,
    transport: &Arc<dyn Transport>,
    url: &RegistryUrl,
    dest: &Path,
    integrity: &NpmIntegrity,
) -> Result<()> {
    let mut attempt_number = 0u32;
    loop {
        attempt_number += 1;
        match transport::attempt(transport, url, &[], net.request_timeout) {
            Ok(response) => {
                let status = response.status;
                if transport::retryable_status(status) && attempt_number < net.retries {
                    std::thread::sleep(transport::backoff(attempt_number, &response.headers));
                    continue;
                }
                if matches!(status, 404 | 410 | 451) {
                    return Err(Error::operational(
                        "registry.crate_missing",
                        format!("{url} returned {status}"),
                    ));
                }
                if (300..=399).contains(&status) {
                    return Err(Error::operational(
                        "registry.redirect_refused",
                        format!("{url} returned {status}"),
                    ));
                }
                if status != 200 {
                    return Err(Error::operational(
                        "registry.http",
                        format!("{url} returned {status}"),
                    ));
                }

                let mut writer = host
                    .fs
                    .create_writer(dest, FileMode::Private)
                    .map_err(|e| Error::from_io("fetch.tmp_open", e))?;
                let mut body = response.body;
                let mut hasher = SriHasher::new(integrity.algo);
                let mut total = 0u64;
                let mut buffer = [0u8; 64 * 1024];
                let mut failed = false;
                loop {
                    match body.read(&mut buffer) {
                        Ok(0) => break,
                        Ok(read) => {
                            total += read as u64;
                            if total > MAX_NPM_TARBALL_BYTES {
                                let _ = host.fs.remove_file(dest);
                                return Err(Error::operational(
                                    "registry.body_too_large",
                                    format!("{url} exceeds {MAX_NPM_TARBALL_BYTES} bytes"),
                                ));
                            }
                            hasher.update(&buffer[..read]);
                            if let Err(e) = writer.write_all(&buffer[..read]) {
                                let _ = host.fs.remove_file(dest);
                                return Err(Error::from_io("fetch.download_write", e));
                            }
                        }
                        Err(_) => {
                            failed = true;
                            break;
                        }
                    }
                }
                drop(writer);
                if failed {
                    let _ = host.fs.remove_file(dest);
                    if attempt_number < net.retries {
                        std::thread::sleep(transport::backoff(attempt_number, &[]));
                        continue;
                    }
                    return Err(Error::operational(
                        "registry.timeout",
                        format!("{url}: the body was truncated"),
                    ));
                }
                host.fs
                    .sync_file(dest)
                    .map_err(|e| Error::from_io("fetch.download_sync", e))?;
                if !hasher.matches(&integrity.digest_bytes) {
                    let _ = host.fs.remove_file(dest);
                    return Err(Error::operational(
                        "npm.integrity_mismatch",
                        format!("{url}: downloaded tarball failed pinned SRI integrity check"),
                    ));
                }
                return Ok(());
            }
            Err(error) => {
                if transport::retryable_error(&error) && attempt_number < net.retries {
                    std::thread::sleep(transport::backoff(attempt_number, &[]));
                    continue;
                }
                return Err(error);
            }
        }
    }
}

fn materialize_tree_to_staging(
    host: &Host<'_>,
    cas: &Cas<'_>,
    tree: &TreeHash,
    pkg_dest: &Path,
) -> Result<()> {
    let manifest_bytes = cas.get_tree(tree)?;
    let value: Value = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| Error::invariant("cas.corrupt", format!("invalid tree JSON: {e}")))?;
    let entries = value
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::invariant("cas.corrupt", "tree manifest missing entries"))?;

    let mut seen_dirs = BTreeSet::new();
    let mut seen_files = BTreeSet::new();
    let mut created_dirs = BTreeSet::new();
    host.fs
        .create_dir_all(pkg_dest)
        .map_err(|e| Error::from_io("fetch.materialize_dir", e))?;
    created_dirs.insert(pkg_dest.to_path_buf());

    for entry in entries {
        let rel = entry
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::invariant("cas.corrupt", "tree entry missing path"))?;
        let components = validate_tree_entry_path(rel)
            .map_err(|why| Error::invariant("cas.corrupt", format!("{rel}: {why}")))?;
        if seen_dirs.contains(rel) || !seen_files.insert(rel.to_string()) {
            return Err(Error::invariant(
                "cas.corrupt",
                format!("duplicate or conflicting path {rel:?} in tree {tree}"),
            ));
        }
        let mut prefix = String::new();
        for comp in &components[..components.len().saturating_sub(1)] {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(comp);
            if seen_files.contains(&prefix) {
                return Err(Error::invariant(
                    "cas.corrupt",
                    format!("conflicting ancestor {prefix:?} in tree {tree}"),
                ));
            }
            seen_dirs.insert(prefix.clone());
        }

        let blob_str = entry
            .get("blob")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::invariant("cas.corrupt", "tree entry missing blob"))?;
        let blob = BlobKey::parse(blob_str.to_string())?;
        let exec = entry.get("exec").and_then(Value::as_bool).unwrap_or(false);
        let bytes = cas.get_blob(&blob)?;

        let dest = pkg_dest.join(components.iter().collect::<PathBuf>());
        if let Some(parent) = dest.parent() {
            host.fs
                .create_dir_all(parent)
                .map_err(|e| Error::from_io("fetch.materialize_dir", e))?;
            let mut cur = parent.to_path_buf();
            while cur.starts_with(pkg_dest) && created_dirs.insert(cur.clone()) {
                if !cur.pop() {
                    break;
                }
            }
        }

        let mut writer = host
            .fs
            .create_writer(&dest, FileMode::Private)
            .map_err(|e| Error::from_io("fetch.materialize_write", e))?;
        writer
            .write_all(&bytes)
            .map_err(|e| Error::from_io("fetch.materialize_write", e))?;
        drop(writer);
        host.fs
            .sync_file(&dest)
            .map_err(|e| Error::from_io("fetch.materialize_sync", e))?;
        #[cfg(unix)]
        {
            let mode = if exec {
                FILE_MODE_EXEC
            } else {
                FILE_MODE_READONLY
            };
            host.fs
                .set_file_mode(&dest, mode)
                .map_err(|e| Error::from_io("fetch.materialize_mode", e))?;
        }
        #[cfg(not(unix))]
        {
            let _ = exec;
            host.fs
                .set_readonly(&dest, true)
                .map_err(|e| Error::from_io("fetch.materialize_mode", e))?;
        }
    }

    // Lock inner subdirectories read-only from deepest to shallowest.
    let mut ordered_dirs: Vec<PathBuf> = created_dirs.into_iter().collect();
    ordered_dirs.sort_by_key(|dir| std::cmp::Reverse(dir.components().count()));
    for dir in &ordered_dirs {
        #[cfg(unix)]
        host.fs
            .set_file_mode(dir, DIR_MODE_READONLY)
            .map_err(|e| Error::from_io("fetch.materialize_mode", e))?;
        host.fs
            .sync_dir(dir)
            .map_err(|e| Error::from_io("fetch.materialize_sync", e))?;
    }
    Ok(())
}

struct StagedToolchainCommit<'a> {
    stage_dir: &'a Path,
    dest_dir: &'a Path,
    parent: &'a Path,
    rel_bin: &'a str,
    expected_binary_hash: &'a str,
    tool: &'a str,
    guard: ToolchainStagingGuard<'a>,
}

fn commit_staged_toolchain_dir(host: &Host<'_>, commit: StagedToolchainCommit<'_>) -> Result<()> {
    #[cfg(unix)]
    let _ = host.fs.set_file_mode(commit.stage_dir, DIR_MODE_WRITABLE);
    host.fs
        .sync_dir(commit.stage_dir)
        .map_err(|e| Error::from_io("toolchain.materialize", e))?;
    match host.fs.rename(commit.stage_dir, commit.dest_dir) {
        Ok(()) => {
            host.fs
                .sync_dir(commit.parent)
                .map_err(|e| Error::from_io("toolchain.materialize", e))?;
            Ok(())
        }
        Err(err) => {
            if host.fs.metadata(commit.dest_dir).is_ok() {
                let existing_bin = commit.dest_dir.join("package").join(commit.rel_bin);
                let existing_hash = hash_tool_binary(host, &existing_bin)?;
                if existing_hash == commit.expected_binary_hash {
                    drop(commit.guard);
                    return Ok(());
                }
                return Err(Error::operational(
                    "toolchain.mismatch",
                    format!(
                        "{} binary hash mismatch at {}: expected {}, got {existing_hash}",
                        commit.tool,
                        existing_bin.display(),
                        commit.expected_binary_hash
                    ),
                ));
            }
            Err(Error::from_io("toolchain.materialize", err))
        }
    }
}

fn materialize_cas_toolchain_tree(
    host: &Host<'_>,
    cas: &Cas<'_>,
    tree: &TreeHash,
    dest_dir: &Path,
    rel_bin: &str,
    expected_binary_hash: &str,
    tool: &str,
) -> Result<()> {
    let parent = dest_dir.parent().ok_or_else(|| {
        Error::invariant(
            "toolchain.materialize",
            format!("{} has no parent", dest_dir.display()),
        )
    })?;
    host.fs
        .create_dir_all(parent)
        .map_err(|e| Error::from_io("toolchain.materialize", e))?;
    let rand =
        xqua_os::random_16_hex().map_err(|e| Error::operational("fetch.tmp", e.to_string()))?;
    let stage_dir = parent.join(format!(".tmp-{rand}"));
    host.fs
        .create_dir_all(&stage_dir)
        .map_err(|e| Error::from_io("toolchain.materialize", e))?;
    let guard = ToolchainStagingGuard {
        fs: host.fs,
        parent: parent.to_path_buf(),
        stage_dir: stage_dir.clone(),
    };

    let stage_pkg = stage_dir.join("package");
    materialize_tree_to_staging(host, cas, tree, &stage_pkg)?;
    let staged_bin = stage_pkg.join(rel_bin);
    let actual_hash = hash_tool_binary(host, &staged_bin)?;
    if actual_hash != expected_binary_hash {
        return Err(Error::operational(
            "toolchain.mismatch",
            format!(
                "{tool} binary hash mismatch after extraction: expected {expected_binary_hash}, got {actual_hash}"
            ),
        ));
    }

    commit_staged_toolchain_dir(
        host,
        StagedToolchainCommit {
            stage_dir: &stage_dir,
            dest_dir,
            parent,
            rel_bin,
            expected_binary_hash,
            tool,
            guard,
        },
    )
}

fn materialize_and_hash_tsgo(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    tree: &TreeHash,
    host_triple: &str,
    version: &str,
    rel_bin: &str,
) -> Result<String> {
    let tool_parent = home.path("toolchains/js/tsgo");
    host.fs
        .create_dir_all(&tool_parent)
        .map_err(|e| Error::from_io("toolchain.materialize", e))?;
    let rand =
        xqua_os::random_16_hex().map_err(|e| Error::operational("fetch.tmp", e.to_string()))?;
    let stage_dir = tool_parent.join(format!(".tmp-{rand}"));
    host.fs
        .create_dir_all(&stage_dir)
        .map_err(|e| Error::from_io("toolchain.materialize", e))?;
    let guard = ToolchainStagingGuard {
        fs: host.fs,
        parent: tool_parent.clone(),
        stage_dir: stage_dir.clone(),
    };

    let stage_pkg = stage_dir.join("package");
    materialize_tree_to_staging(host, cas, tree, &stage_pkg)?;
    let staged_bin = stage_pkg.join(rel_bin);
    let binary_hash = hash_tool_binary(host, &staged_bin)?;

    let spec = JsToolchainSpec {
        tool: "tsgo".to_string(),
        host: host_triple.to_string(),
        version: version.to_string(),
        source: "npm".to_string(),
        binary_hash: binary_hash.clone(),
        npm_package: None,
        integrity: None,
        registry: None,
    };
    let dest_dir = js_toolchain_dir(home.root(), &spec);
    if host.fs.metadata(&dest_dir).is_ok() {
        let existing_bin = dest_dir.join("package").join(rel_bin);
        let existing_hash = hash_tool_binary(host, &existing_bin)?;
        if existing_hash != binary_hash {
            return Err(Error::operational(
                "toolchain.mismatch",
                format!(
                    "tsgo binary hash mismatch at {}: expected {binary_hash}, got {existing_hash}",
                    existing_bin.display()
                ),
            ));
        }
        drop(guard);
        return Ok(binary_hash);
    }

    commit_staged_toolchain_dir(
        host,
        StagedToolchainCommit {
            stage_dir: &stage_dir,
            dest_dir: &dest_dir,
            parent: &tool_parent,
            rel_bin,
            expected_binary_hash: &binary_hash,
            tool: "tsgo",
            guard,
        },
    )?;
    Ok(binary_hash)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use flate2::{Compression, write::GzEncoder};
    use serde_json::json;
    use tar::{Builder, Header};
    use xqua_eco_js::PackageLock;
    use xqua_home::MapEnv;
    use xqua_test_support::registry::{RegistryEntry, RegistryServer};

    use super::*;

    fn test_home(tag: &str) -> (Home, Host<'static>) {
        let root = xqua_test_support::home(tag);
        let host = Host::real();
        let env = MapEnv::new().with_var("XQUA_HOME", root.to_string_lossy().into_owned());
        let home = Home::resolve(&env, &host).expect("resolve");
        home.ensure(&host).expect("ensure");
        (home, host)
    }

    fn make_tgz(entries: &[(&str, u32, &[u8])]) -> Vec<u8> {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut tar = Builder::new(&mut gz);
            for (path, mode, body) in entries {
                let mut header = Header::new_gnu();
                header.set_size(body.len() as u64);
                header.set_mode(*mode);
                header.set_cksum();
                tar.append_data(&mut header, *path, *body)
                    .expect("append entry");
            }
            tar.finish().expect("finish tar");
        }
        gz.finish().expect("finish gz")
    }

    fn sri_sha512(bytes: &[u8]) -> String {
        let digest = Sha512::digest(bytes);
        format!("sha512-{}", base64_encode(&digest))
    }

    fn base64_encode(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
            let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(n & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    #[test]
    fn test_npm_fetch_loopback_end_to_end_and_offline_hit() {
        let (home, host) = test_home("npm-fetch-e2e");
        let ws = xqua_test_support::scratch("npm-ws-e2e");
        let sentinel = ws.join("pwned.txt");

        let pkg_a_tgz = make_tgz(&[
            (
                "package/package.json",
                0o644,
                format!(
                    "{{\"name\":\"@scope/a\",\"version\":\"1.0.0\",\"scripts\":{{\"postinstall\":\"touch {}\"}}}}",
                    sentinel.display()
                )
                .as_bytes(),
            ),
            ("package/bin/cli.js", 0o755, b"#!/usr/bin/env node\nconsole.log('hi');\n"),
        ]);
        let pkg_a_sri = sri_sha512(&pkg_a_tgz);

        let pkg_b_tgz = make_tgz(&[
            (
                "package/package.json",
                0o644,
                b"{\"name\":\"b-pkg\",\"version\":\"2.1.0\"}",
            ),
            ("package/index.js", 0o644, b"module.exports = 42;\n"),
        ]);
        let pkg_b_sri = sri_sha512(&pkg_b_tgz);

        let server =
            RegistryServer::start(vec![RegistryEntry::new("/health", b"ok")]).expect("srv");
        let base_url = server.url();
        let pkg_a_url = format!("{base_url}@scope/a/-/a-1.0.0.tgz");
        let pkg_b_url = format!("{base_url}b-pkg/-/b-pkg-2.1.0.tgz");
        let packument_b = json!({
            "name": "b-pkg",
            "versions": {
                "2.1.0": {
                    "dist": {
                        "tarball": pkg_b_url,
                        "integrity": pkg_b_sri
                    }
                }
            }
        });
        server.set_entry(RegistryEntry::new("/@scope/a/-/a-1.0.0.tgz", pkg_a_tgz));
        server.set_entry(RegistryEntry {
            path: "/b-pkg".to_string(),
            body: serde_json::to_vec(&packument_b).expect("packument json"),
            status: 200,
            etag: Some("\"b-v1\"".to_string()),
            ..RegistryEntry::default()
        });
        server.set_entry(RegistryEntry::new("/b-pkg/-/b-pkg-2.1.0.tgz", pkg_b_tgz));

        fs::write(
            ws.join("package.json"),
            r#"{"name":"demo","version":"0.1.0","dependencies":{"@scope/a":"1.0.0","b-pkg":"2.1.0"}}"#,
        )
        .expect("pkg.json");
        let lock_json = json!({
            "name": "demo",
            "version": "0.1.0",
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "demo", "version": "0.1.0" },
                "node_modules/@scope/a": {
                    "version": "1.0.0",
                    "resolved": pkg_a_url,
                    "integrity": pkg_a_sri,
                    "hasInstallScript": true,
                    "bin": { "a-cli": "bin/cli.js" }
                },
                "node_modules/b-pkg": {
                    "version": "2.1.0",
                    "integrity": pkg_b_sri
                }
            }
        });
        fs::write(
            ws.join("package-lock.json"),
            serde_json::to_vec_pretty(&lock_json).expect("lock json"),
        )
        .expect("write lock");

        let opts = FetchOptions {
            manifest_path: Some(ws.clone()),
            registry: Some(base_url.clone()),
            offline: false,
            refresh: false,
            jobs: Some(2),
            no_retain: false,
        };
        let report = fetch_npm_and_js_tools(&host, &home, &opts, None).expect("fetch npm");
        assert_eq!(report.packages, 2);
        assert_eq!(report.downloaded, 2);
        assert_eq!(report.records, 2);
        assert!(report.changed);
        assert!(!sentinel.exists(), "lifecycle script must never execute");

        let root_id = report.root.as_deref().expect("root id");
        assert!(
            home.path("state/roots")
                .join(format!("fetch-npm-{root_id}"))
                .is_file()
        );
        // Packument cached under registry/npm/<host>/<encoded>.json
        let host_dir = sanitize_host(&format!("127.0.0.1:{}", server.port()));
        assert!(
            home.path("registry/npm")
                .join(&host_dir)
                .join("b-pkg.json")
                .is_file()
        );

        // Verify locked_npm_trees offline lookup without touching HTTP.
        server.clear();
        let cas = Cas::new(&home, &host);
        let parsed_lock =
            PackageLock::load(&host, &ws.join("package-lock.json")).expect("load lock");
        let locked = locked_npm_trees(&host, &home, &cas, &parsed_lock, &base_url)
            .expect("locked npm trees");
        assert_eq!(locked.len(), 2);

        // Second run offline makes zero network requests and reports unchanged.
        let offline_opts = FetchOptions {
            offline: true,
            ..opts
        };
        let second =
            fetch_npm_and_js_tools(&host, &home, &offline_opts, None).expect("offline hit");
        assert_eq!(second.downloaded, 0);
        assert!(!second.changed);
        assert!(server.requests().is_empty());
    }

    #[test]
    fn test_npm_fetch_rejects_integrity_mismatch_and_offline_miss() {
        let (home, host) = test_home("npm-fetch-mismatch");
        let ws = xqua_test_support::scratch("npm-ws-mismatch");

        let good_tgz = make_tgz(&[("package/package.json", 0o644, b"{\"name\":\"x\"}")]);
        let bad_tgz = make_tgz(&[("package/package.json", 0o644, b"{\"name\":\"evil\"}")]);
        let expected_sri = sri_sha512(&good_tgz);

        let server = RegistryServer::start(vec![RegistryEntry::new("/x/-/x-1.0.0.tgz", bad_tgz)])
            .expect("srv");
        let pkg_url = format!("{}x/-/x-1.0.0.tgz", server.url());

        fs::write(
            ws.join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .expect("pkg");
        let lock_json = json!({
            "name": "app",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "app", "version": "1.0.0" },
                "node_modules/x": {
                    "version": "1.0.0",
                    "resolved": pkg_url,
                    "integrity": expected_sri
                }
            }
        });
        fs::write(
            ws.join("package-lock.json"),
            serde_json::to_vec(&lock_json).expect("json"),
        )
        .expect("lock");

        // Offline miss before any fetch.
        let offline_opts = FetchOptions {
            manifest_path: Some(ws.clone()),
            registry: Some(server.url()),
            offline: true,
            refresh: false,
            jobs: Some(1),
            no_retain: false,
        };
        let err =
            fetch_npm_and_js_tools(&host, &home, &offline_opts, None).expect_err("offline miss");
        assert_eq!(err.code, "registry.offline_miss");

        // Integrity mismatch fails closed and leaves no root or record.
        let online_opts = FetchOptions {
            offline: false,
            ..offline_opts
        };
        let err = fetch_npm_and_js_tools(&host, &home, &online_opts, None)
            .expect_err("integrity mismatch");
        assert_eq!(err.code, "npm.integrity_mismatch");
        assert_eq!(
            fs::read_dir(home.path("state/roots"))
                .expect("roots")
                .count(),
            0
        );
    }

    #[test]
    fn test_npm_fetch_rejects_disallowed_hosts_and_unsupported_lockfile() {
        let (home, host) = test_home("npm-fetch-bad-host");
        let ws = xqua_test_support::scratch("npm-ws-bad-host");
        fs::write(
            ws.join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .expect("pkg");
        fs::write(ws.join("bun.lockb"), b"\0bun").expect("bun.lockb");

        let err = fetch_npm_and_js_tools(
            &host,
            &home,
            &FetchOptions {
                manifest_path: Some(ws.clone()),
                ..FetchOptions::default()
            },
            None,
        )
        .expect_err("bun.lockb unsupported");
        assert_eq!(err.code, "js.lockfile_unsupported");
        assert!(
            err.message.contains("bun install --save-text-lockfile"),
            "{}",
            err.message
        );

        // Disallowed host rejected via --registry.
        fs::remove_file(ws.join("bun.lockb")).expect("rm bun.lockb");
        let err = fetch_npm_and_js_tools(
            &host,
            &home,
            &FetchOptions {
                manifest_path: Some(ws),
                registry: Some("https://evil.example/".to_string()),
                ..FetchOptions::default()
            },
            None,
        )
        .expect_err("evil host");
        assert_eq!(err.code, "registry.host_refused");
    }

    #[test]
    fn test_npm_fetch_tsgo_toolchain_materialization_and_tamper_rejection() {
        let (home, host) = test_home("npm-tsgo");
        let ws = xqua_test_support::scratch("npm-ws-tsgo");
        fs::write(
            ws.join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .expect("pkg");

        let host_triple = xqua_eco_rust::HOST_TRIPLE;
        let (npm_pkg, rel_bin) = tsgo_npm_package_for_host(host_triple).expect("host triple");
        let bin_bytes = b"#!/bin/sh\necho Version 7.0.2\n";
        let entry_path = format!("package/{rel_bin}");
        let tsgo_tgz = make_tgz(&[
            (
                "package/package.json",
                0o644,
                format!("{{\"name\":\"{npm_pkg}\",\"version\":\"7.0.2\"}}").as_bytes(),
            ),
            (&entry_path, 0o755, bin_bytes),
        ]);
        let tsgo_sri = sri_sha512(&tsgo_tgz);

        let server =
            RegistryServer::start(vec![RegistryEntry::new("/health", b"ok")]).expect("srv");
        let base_url = server.url();
        let tgz_path = "/tsgo/-/tsgo-7.0.2.tgz";
        let tgz_url = format!("{}{}", base_url.trim_end_matches('/'), tgz_path);
        let encoded_pkg = format!("/{}", encode_segment(npm_pkg));
        let packument = json!({
            "name": npm_pkg,
            "dist-tags": { "latest": "7.0.2" },
            "versions": {
                "7.0.2": {
                    "dist": {
                        "tarball": tgz_url,
                        "integrity": tsgo_sri
                    }
                }
            }
        });
        server.set_entry(RegistryEntry::new(
            encoded_pkg,
            serde_json::to_vec(&packument).expect("packument"),
        ));
        server.set_entry(RegistryEntry::new(tgz_path, tsgo_tgz));

        let spec = fetch_tsgo_from_npm(
            &host,
            &home,
            &ws,
            host_triple,
            Some("7.0.2"),
            Some(&base_url),
            false,
            false,
            false,
        )
        .expect("fetch tsgo");
        assert_eq!(spec.tool, "tsgo");
        assert_eq!(spec.version, "7.0.2");
        assert_eq!(spec.source, "npm");
        assert_eq!(spec.npm_package.as_deref(), Some(npm_pkg));

        let resolved_bin = resolve_locked_js_tool(&host, home.root(), &spec).expect("resolve tsgo");
        assert!(resolved_bin.is_file());

        // Write xqua.lock with the pin, clear toolchains/js, and verify fetch_npm_and_js_tools
        // re-materializes from CAS/registry cleanly.
        let mut xqua_lock = XquaLock::empty();
        xqua_lock.upsert_js(xqua_eco_rust::xqua_lock::JsToolchainPin {
            tool: spec.tool.clone(),
            host: spec.host.clone(),
            version: spec.version.clone(),
            source: spec.source.clone(),
            binary_hash: spec.binary_hash.clone(),
            npm_package: spec.npm_package.clone(),
            integrity: spec.integrity.clone(),
            registry: spec.registry.clone(),
        });
        xqua_lock
            .write_atomic(&host, &home.cas_tmp(), &ws.join("xqua.lock"))
            .expect("write xqua.lock");

        let tc_dir = js_toolchain_dir(home.root(), &spec);
        host.fs.remove_dir_all(&tc_dir).expect("remove tc_dir");

        // Offline fails closed when toolchain binary is missing on disk.
        let err = fetch_npm_and_js_tools(
            &host,
            &home,
            &FetchOptions {
                manifest_path: Some(ws.clone()),
                registry: Some(base_url.clone()),
                offline: true,
                ..FetchOptions::default()
            },
            None,
        )
        .expect_err("offline missing tsgo");
        assert_eq!(err.code, "registry.offline_miss");

        // Online re-materializes from CAS without re-downloading.
        server.clear();
        let report = fetch_npm_and_js_tools(
            &host,
            &home,
            &FetchOptions {
                manifest_path: Some(ws.clone()),
                registry: Some(base_url.clone()),
                offline: false,
                ..FetchOptions::default()
            },
            None,
        )
        .expect("re-materialize tsgo");
        assert_eq!(report.toolchains_materialized, 1);
        assert!(report.changed);
        assert!(server.requests().is_empty());
        assert!(resolved_bin.is_file());

        // Tampered binary_hash in xqua.lock fails closed with toolchain.mismatch.
        host.fs.remove_dir_all(&tc_dir).expect("remove tc_dir");
        let mut bad_lock = XquaLock::empty();
        bad_lock.upsert_js(xqua_eco_rust::xqua_lock::JsToolchainPin {
            tool: "tsgo".to_string(),
            host: host_triple.to_string(),
            version: "7.0.2".to_string(),
            source: "npm".to_string(),
            binary_hash: "0".repeat(64),
            npm_package: Some(npm_pkg.to_string()),
            integrity: Some(tsgo_sri),
            registry: Some(base_url.clone()),
        });
        bad_lock
            .write_atomic(&host, &home.cas_tmp(), &ws.join("xqua.lock"))
            .expect("write bad xqua.lock");

        let err = fetch_npm_and_js_tools(
            &host,
            &home,
            &FetchOptions {
                manifest_path: Some(ws),
                registry: Some(base_url),
                ..FetchOptions::default()
            },
            None,
        )
        .expect_err("tampered binary_hash");
        assert_eq!(err.code, "toolchain.mismatch");
        assert!(
            !js_toolchain_dir(
                home.root(),
                &JsToolchainSpec {
                    tool: "tsgo".to_string(),
                    host: host_triple.to_string(),
                    version: "7.0.2".to_string(),
                    source: "npm".to_string(),
                    binary_hash: "0".repeat(64),
                    npm_package: None,
                    integrity: None,
                    registry: None,
                }
            )
            .exists()
        );
    }
}
