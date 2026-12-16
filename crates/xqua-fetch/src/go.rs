//! Hermetic Go module proxy fetch.
//!
//! A pinned module is downloaded from `{proxy}/{escaped}/@v/{ver}.info`,
//! `.mod`, and `.zip`. The `.mod` body must match the `go.sum` `/go.mod`
//! `h1:` line ([`compute_go_mod_h1`]). The zip must use the unescaped
//! `<module>@<version>/` prefix and match the archive `h1:` line
//! ([`compute_go_dirhash_h1`], `dirhash.Hash1`). The tree is renamed
//! atomically onto `store/go/<pkg_key>`, including
//! `cache/download/<escaped>/@v/<ver>.{ziphash,mod,info}`.
//!
//! [`go_pkg_lock`] is `registry/locks/crate/go-<stem>.lock` (rank 15). The
//! stem is [`go_lock_file_stem`]. `.info` and `.mod` take rank 24 and drop
//! it before the zip download. Retry is `100ms * 2^(n-1)` on `host.clock`,
//! at most 3 attempts, and only for HTTP 429/502/503/504 or a transient
//! transport error. HTTP 400/401/403/404/410 and `go.sum_mismatch` fail on
//! the first response.
//!
//! After the module is in `store/go`, that tree is published into the CAS.
//! Rank 15 stays held: it is below the publish ranks, so
//! the order is `15 -> 24 (drop) -> 20s -> 29s -> drop 20s -> 50/60 -> 40x`.
//! `options.retain` (the default) writes that tree digest to
//! `state/roots/fetch-go-<root_id>`. `--no-retain` sets `retain` false, or
//! [`go_retain_scope`] on the calling thread, and skips the root.

use std::{
    cell::Cell,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use xqua_cas::canonical_json;
use xqua_eco_go::{
    CanonicalGoModulePath, GO_ZIP_BOMB_RATIO, GoSumHash, MAX_GO_MOD_BYTES, MAX_GO_UNPACKED_BYTES,
    MAX_GO_ZIP_BYTES, MAX_GO_ZIP_ENTRIES, compute_go_dirhash_h1, compute_go_mod_h1,
    escape_module_path, go_lock_file_stem, go_lock_root_id, go_package_key,
};
use xqua_home::Home;
use xqua_os::{Clock, Error, FileMode, Fs, Host, LockMode, Result, atomic_write, lock_with};

use crate::{
    cache::sanitize_host,
    extract::{self, StagedCrate, StagedFile},
    fetch::{acquire_publish_gate, insert_root_tree},
    registry_url::{RegistryUrl, is_loopback},
    transport::{self, NetworkConfig, Transport, UreqTransport},
    zip::{self, ZIP_RATIO_MIN_UNPACKED, ZipLimits},
};

/// JSON record at `registry/go/records/<pkg_key>.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoPackageRecord {
    /// Schema version.
    pub v: u32,
    /// [`go_package_key`].
    pub pkg_key: String,
    /// Unescaped module path.
    pub module: String,
    /// Unescaped version (`v1.2.3`).
    pub version: String,
    /// Archive `h1:` from `go.sum`.
    pub zip_hash: String,
    /// `/go.mod` `h1:` from `go.sum`.
    pub mod_hash: String,
    /// Home-relative store directory, slash separated.
    pub store_rel: String,
}

/// One module to fetch. Hashes are the `go.sum` `h1:` lines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoModuleRequest {
    /// Unescaped module path (`github.com/Azure/mod`, not `!azure`).
    pub module: String,
    /// Unescaped canonical version, including the leading `v`.
    pub version: String,
    /// `h1:` archive digest.
    pub zip_hash: String,
    /// `h1:` digest of the `/go.mod` line.
    pub mod_hash: String,
}

/// Fetch policy for [`fetch_go`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoFetchOptions {
    /// Fail with `registry.offline_miss` when the module is not already stored.
    pub offline: bool,
    /// Override `[registry.go].default_url`.
    pub proxy_url: Option<String>,
    /// Write `state/roots/fetch-go-<root_id>` after the CAS publish.
    /// `--no-retain` sets this false. The default is true.
    pub retain: bool,
}

impl Default for GoFetchOptions {
    fn default() -> Self {
        Self {
            offline: false,
            proxy_url: None,
            retain: true,
        }
    }
}

thread_local! {
    static GO_RETAIN: Cell<Option<bool>> = const { Cell::new(None) };
}

/// Calling-thread override for [`GoFetchOptions::retain`].
///
/// `xqua fetch --no-retain` uses this because `xqua_engine::fetch_go` builds
/// options with [`GoFetchOptions::default`] (`retain: true`). The override
/// ends when the guard drops.
#[must_use = "the retain override ends when this guard drops"]
pub struct GoRetainScope {
    prev: Option<bool>,
}

impl Drop for GoRetainScope {
    fn drop(&mut self) {
        GO_RETAIN.with(|slot| slot.set(self.prev));
    }
}

/// Force module-fetch retention for this thread until the guard drops.
pub fn go_retain_scope(retain: bool) -> GoRetainScope {
    let prev = GO_RETAIN.with(|slot| slot.get());
    GO_RETAIN.with(|slot| slot.set(Some(retain)));
    GoRetainScope { prev }
}

fn effective_retain(options: &GoFetchOptions) -> bool {
    GO_RETAIN.with(|slot| slot.get().unwrap_or(options.retain))
}

/// One committed or cache-hit module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoFetchedModule {
    /// Package record.
    pub record: GoPackageRecord,
    /// Absolute store directory (`store/go/<pkg_key>`).
    pub store_path: PathBuf,
    /// True when the store and record were already present.
    pub cached: bool,
}

/// Summary of one [`fetch_go`] call.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GoFetchReport {
    /// Modules in canonical `(module, version)` order.
    pub modules: Vec<GoFetchedModule>,
    /// Modules downloaded on this call.
    pub downloaded: usize,
    /// Modules served from the store.
    pub cached: usize,
}

/// Rank-15 per-module lock: `registry/locks/crate/go-<stem>.lock`.
pub fn go_pkg_lock(home: &Home, module: &str, version: &str) -> PathBuf {
    let stem = go_lock_file_stem(module, version);
    home.path("registry/locks/crate")
        .join(format!("go-{stem}.lock"))
}

/// `store/go/<pkg_key>`.
pub fn go_store_dir(home: &Home, pkg_key: &str) -> PathBuf {
    home.path("store/go").join(pkg_key)
}

/// `registry/go/records/<pkg_key>.json`.
pub fn go_record_path(home: &Home, pkg_key: &str) -> PathBuf {
    home.registry_go()
        .join("records")
        .join(format!("{pkg_key}.json"))
}

/// Relative module directory inside the store: `<escaped-path>@<escaped-ver>`.
/// The version is attached to the last path element, matching `GOMODCACHE`.
pub fn go_module_dir_rel(escaped_module: &str, escaped_version: &str) -> String {
    match escaped_module.rfind('/') {
        Some(idx) => format!(
            "{}{}@{}",
            &escaped_module[..=idx],
            &escaped_module[idx + 1..],
            escaped_version
        ),
        None => format!("{escaped_module}@{escaped_version}"),
    }
}

/// `cache/download/<escaped>/@v/<ver>.<kind>` with `kind` in `ziphash`, `mod`, `info`.
pub fn go_download_cache_rel(escaped_module: &str, escaped_version: &str, kind: &str) -> String {
    format!("cache/download/{escaped_module}/@v/{escaped_version}.{kind}")
}

/// Fetch `requests` with the production TLS transport.
pub fn fetch_go(
    host: &Host<'_>,
    home: &Home,
    requests: &[GoModuleRequest],
    options: &GoFetchOptions,
) -> Result<GoFetchReport> {
    let config = home.config(host)?;
    let net = network(&config, options);
    let transport: Arc<dyn Transport> = Arc::new(UreqTransport::new(&net));
    execute(
        host,
        home,
        requests,
        options,
        &config.registry_go.allowed_hosts,
        &config.registry_go.default_url,
        &net,
        transport,
    )
}

/// Same pipeline as [`fetch_go`] over an injected [`Transport`].
pub fn fetch_go_with_transport(
    host: &Host<'_>,
    home: &Home,
    requests: &[GoModuleRequest],
    options: &GoFetchOptions,
    transport: Arc<dyn Transport>,
) -> Result<GoFetchReport> {
    let config = home.config(host)?;
    let net = network(&config, options);
    execute(
        host,
        home,
        requests,
        options,
        &config.registry_go.allowed_hosts,
        &config.registry_go.default_url,
        &net,
        transport,
    )
}

fn network(config: &xqua_home::Config, options: &GoFetchOptions) -> NetworkConfig {
    let mut net = NetworkConfig::from_config(config);
    if options.offline {
        net.offline = true;
    }
    net
}

struct PlanItem {
    module: String,
    version: String,
    escaped_module: String,
    escaped_version: String,
    zip_hash: GoSumHash,
    mod_hash: GoSumHash,
    pkg_key: String,
}

struct FetchEnv<'a, 'h> {
    host: &'a Host<'h>,
    home: &'a Home,
    net: &'a NetworkConfig,
    allowed_hosts: &'a [String],
    proxy_base: &'a str,
    transport: &'a Arc<dyn Transport>,
    retain: bool,
    root_id: &'a str,
}

#[allow(clippy::too_many_arguments)]
fn execute(
    host: &Host<'_>,
    home: &Home,
    requests: &[GoModuleRequest],
    options: &GoFetchOptions,
    allowed_hosts: &[String],
    default_proxy: &str,
    net: &NetworkConfig,
    transport: Arc<dyn Transport>,
) -> Result<GoFetchReport> {
    let mut plans = Vec::with_capacity(requests.len());
    for request in requests {
        plans.push(plan_item(request)?);
    }
    plans
        .sort_by(|left, right| (&left.module, &left.version).cmp(&(&right.module, &right.version)));
    let proxy_owned = options.proxy_url.clone();
    let proxy_base = proxy_owned.as_deref().unwrap_or(default_proxy);
    let retain = effective_retain(options);
    let root_id = if retain {
        let keys: Vec<&str> = plans.iter().map(|item| item.pkg_key.as_str()).collect();
        go_lock_root_id(&keys)
    } else {
        String::new()
    };
    let env = FetchEnv {
        host,
        home,
        net,
        allowed_hosts,
        proxy_base,
        transport: &transport,
        retain,
        root_id: &root_id,
    };
    let mut report = GoFetchReport::default();
    for item in &plans {
        let fetched = fetch_one(&env, item)?;
        if fetched.cached {
            report.cached += 1;
        } else {
            report.downloaded += 1;
        }
        report.modules.push(fetched);
    }
    Ok(report)
}

fn plan_item(request: &GoModuleRequest) -> Result<PlanItem> {
    let module = CanonicalGoModulePath::parse(&request.module)?;
    let version = xqua_eco_go::manifest::check_module_version(&request.version)?;
    let zip_hash = GoSumHash::parse(&request.zip_hash)?;
    let mod_hash = GoSumHash::parse(&request.mod_hash)?;
    Ok(PlanItem {
        escaped_module: module.escaped()?,
        escaped_version: escape_module_path(&version)?,
        pkg_key: go_package_key(module.as_str(), &version),
        module: module.as_str().to_string(),
        version,
        zip_hash,
        mod_hash,
    })
}

fn fetch_one(env: &FetchEnv<'_, '_>, item: &PlanItem) -> Result<GoFetchedModule> {
    let home = env.home.renew_lock_deadline(env.host.clock.mono_ns());
    let lock_path = go_pkg_lock(&home, &item.module, &item.version);
    let _module_lock = lock_with(
        env.host.fs,
        &lock_path,
        LockMode::Exclusive,
        home.lock_deadline_ns(),
        env.host.clock,
    )?;
    if let Some(record) = load_hit(env.host, &home, item)? {
        if env.retain {
            publish_fetched_tree(env, &go_store_dir(&home, &item.pkg_key))?;
        }
        return Ok(fetched(record, &home, true));
    }
    if env.net.offline {
        return Err(Error::operational(
            "registry.offline_miss",
            format!("{}@{} is not in the go store", item.module, item.version),
        ));
    }
    let (info_url, mod_url, zip_url) = proxy_urls(env, item)?;
    let (info, mod_bytes) = fetch_info_and_mod(env, &home, item, &info_url, &mod_url)?;
    let seq = next_seq();
    let pid = std::process::id();
    let cas_tmp = home.cas_tmp();
    env.host
        .fs
        .create_dir_all(&cas_tmp)
        .map_err(|err| Error::from_io("go.staging", err))?;
    let part = cas_tmp.join(format!("go-{pid}-{seq}.part"));
    let unpack = cas_tmp.join(format!("go-unpack-{pid}-{seq}"));
    let commit = cas_tmp.join(format!("go-commit-{pid}-{seq}"));
    let mut guard = StagingGuard {
        fs: env.host.fs,
        part: part.clone(),
        unpack: unpack.clone(),
        commit: PathBuf::new(),
    };
    let zip_bytes = download(env, &zip_url, MAX_GO_ZIP_BYTES, "go.zip_too_large")?;
    write_bytes(env.host, &part, &zip_bytes)?;
    let extracted = zip::extract_zip_archive(env.host, &zip_bytes, &unpack, &go_zip_limits())
        .map_err(map_zip_error)?;
    let files = read_module_files(env.host, &unpack, &extracted, &item.module, &item.version)?;
    verify_zip_hash(item, &files)?;
    let zip_mod = files
        .iter()
        .find(|(name, _)| name == "go.mod")
        .map(|(_, bytes)| bytes.as_slice())
        .ok_or_else(|| {
            Error::operational(
                "go.zip_corrupt",
                format!("{}@{} zip is missing go.mod", item.module, item.version),
            )
        })?;
    if zip_mod != mod_bytes.as_slice() {
        return Err(sum_mismatch(format!(
            "{}@{} zip go.mod does not match the proxy .mod",
            item.module, item.version
        )));
    }
    env.host
        .fs
        .create_dir_all(&commit)
        .map_err(|err| Error::from_io("go.staging", err))?;
    guard.commit = commit.clone();
    materialize(
        env.host,
        &commit,
        &item.escaped_module,
        &item.escaped_version,
        &files,
        info.as_slice(),
        &mod_bytes,
        item.zip_hash.as_str(),
    )?;
    let store = go_store_dir(&home, &item.pkg_key);
    commit_store(env.host, &commit, &store)?;
    guard.commit = PathBuf::new();
    publish_fetched_tree(env, &store)?;
    let record = GoPackageRecord {
        v: 1,
        pkg_key: item.pkg_key.clone(),
        module: item.module.clone(),
        version: item.version.clone(),
        zip_hash: item.zip_hash.as_str().to_string(),
        mod_hash: item.mod_hash.as_str().to_string(),
        store_rel: format!("store/go/{}", item.pkg_key),
    };
    let record_bytes = canonical_json(&record)?;
    atomic_write(
        env.host.fs,
        &home.cas_tmp(),
        &go_record_path(&home, &item.pkg_key),
        &record_bytes,
        FileMode::Private,
    )
    .map_err(|err| Error::from_io("go.record_write", err))?;
    drop(guard);
    Ok(fetched(record, &home, false))
}

/// Publish `dir` into the CAS. Rank 15 is already held and rank 24 is not.
/// When `env.retain` is set the sequence is `20s -> 29s -> drop 20s -> 50/60 -> 40x`.
fn publish_fetched_tree(env: &FetchEnv<'_, '_>, dir: &Path) -> Result<()> {
    let staged = staged_tree(env.host, dir)?;
    let renewed = env.home.renew_lock_deadline(env.host.clock.mono_ns());
    let gate = if env.retain {
        Some(acquire_publish_gate(env.host, &renewed)?)
    } else {
        None
    };
    let home = renewed.renew_lock_deadline(env.host.clock.mono_ns());
    let (tree, _blobs, _bytes) = extract::publish(env.host, &home, &staged)?;
    if env.retain {
        let name = format!("fetch-go-{}", env.root_id);
        let root_path = home.path("state/roots").join(&name);
        let root_lock = home
            .path("registry/locks/root")
            .join(format!("{name}.lock"));
        insert_root_tree(env.host, &home, &root_path, &root_lock, tree.as_str())?;
    }
    drop(gate);
    Ok(())
}

fn staged_tree(host: &Host<'_>, dir: &Path) -> Result<StagedCrate> {
    let mut files = Vec::new();
    walk_files(host, dir, "", &mut files)?;
    Ok(StagedCrate {
        dir: dir.to_path_buf(),
        files,
    })
}

fn walk_files(
    host: &Host<'_>,
    dir: &Path,
    prefix: &str,
    files: &mut Vec<StagedFile>,
) -> Result<()> {
    let entries = host
        .fs
        .read_dir(dir)
        .map_err(|err| Error::from_io("go.store_read", err))?;
    for entry in entries {
        if entry.name == "." || entry.name == ".." {
            continue;
        }
        let rel = if prefix.is_empty() {
            entry.name.clone()
        } else {
            format!("{prefix}/{}", entry.name)
        };
        let path = dir.join(&entry.name);
        if entry.is_dir {
            walk_files(host, &path, &rel, files)?;
        } else {
            let meta = host
                .fs
                .metadata(&path)
                .map_err(|err| Error::from_io("go.store_read", err))?;
            files.push(StagedFile {
                path: rel,
                size: meta.len,
                exec: false,
            });
        }
    }
    Ok(())
}

fn fetched(record: GoPackageRecord, home: &Home, cached: bool) -> GoFetchedModule {
    let store_path = go_store_dir(home, &record.pkg_key);
    GoFetchedModule {
        record,
        store_path,
        cached,
    }
}

fn load_hit(host: &Host<'_>, home: &Home, item: &PlanItem) -> Result<Option<GoPackageRecord>> {
    let path = go_record_path(home, &item.pkg_key);
    let bytes = match host.fs.read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(Error::from_io("go.record_read", err)),
    };
    let record: GoPackageRecord = serde_json::from_slice(&bytes).map_err(|err| {
        Error::operational(
            "registry.malformed",
            format!("go record is invalid JSON: {err}"),
        )
    })?;
    if record.v != 1
        || record.pkg_key != item.pkg_key
        || record.module != item.module
        || record.version != item.version
        || record.zip_hash != item.zip_hash.as_str()
        || record.mod_hash != item.mod_hash.as_str()
    {
        return Ok(None);
    }
    let store = go_store_dir(home, &item.pkg_key);
    match host.fs.metadata(&store) {
        Ok(meta) if meta.is_dir => {}
        _ => return Ok(None),
    }
    let ziphash = join_rel(
        &store,
        &go_download_cache_rel(&item.escaped_module, &item.escaped_version, "ziphash"),
    );
    let expected = format!("{}\n", item.zip_hash.as_str());
    match host.fs.read(&ziphash) {
        Ok(bytes) if bytes == expected.as_bytes() => Ok(Some(record)),
        Ok(_) => Ok(None),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(Error::from_io("go.record_read", err)),
    }
}

fn proxy_urls(
    env: &FetchEnv<'_, '_>,
    item: &PlanItem,
) -> Result<(RegistryUrl, RegistryUrl, RegistryUrl)> {
    let base = check_go_url(env.proxy_base, env.allowed_hosts)?;
    let stem = format!("{}/@v/{}", item.escaped_module, item.escaped_version);
    Ok((
        base.join(&format!("{stem}.info"))?,
        base.join(&format!("{stem}.mod"))?,
        base.join(&format!("{stem}.zip"))?,
    ))
}

/// Rank 24 covers `.info` and `.mod` only. The guard drops before the caller
/// downloads the zip.
fn fetch_info_and_mod(
    env: &FetchEnv<'_, '_>,
    home: &Home,
    item: &PlanItem,
    info_url: &RegistryUrl,
    mod_url: &RegistryUrl,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let renewed = home.renew_lock_deadline(env.host.clock.mono_ns());
    let lock_path = renewed
        .path("registry/locks/index")
        .join(format!("{}.lock", sanitize_host(info_url.host())));
    let _index = lock_with(
        env.host.fs,
        &lock_path,
        LockMode::Exclusive,
        renewed.lock_deadline_ns(),
        env.host.clock,
    )?;
    let info = download(
        env,
        info_url,
        u64::try_from(MAX_GO_MOD_BYTES).unwrap_or(u64::MAX),
        "go.mod_too_large",
    )?;
    let mod_bytes = download(
        env,
        mod_url,
        u64::try_from(MAX_GO_MOD_BYTES).unwrap_or(u64::MAX),
        "go.mod_too_large",
    )?;
    parse_info(&info, &item.version)?;
    let got = compute_go_mod_h1(&mod_bytes);
    if got.as_str() != item.mod_hash.as_str() {
        return Err(sum_mismatch(format!(
            "{}@{} proxy .mod h1 does not match go.sum",
            item.module, item.version
        )));
    }
    Ok((info, mod_bytes))
}

fn parse_info(bytes: &[u8], version: &str) -> Result<()> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|_| Error::operational("registry.malformed", "Go module .info is not JSON"))?;
    let got = value
        .get("Version")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            Error::operational("registry.malformed", "Go module .info is missing Version")
        })?;
    if got != version {
        return Err(Error::operational(
            "go.mod_invalid",
            format!("Go module .info version {got} does not match {version}"),
        ));
    }
    Ok(())
}

fn go_zip_limits() -> ZipLimits {
    ZipLimits {
        max_archive_bytes: MAX_GO_ZIP_BYTES,
        max_unpacked_bytes: MAX_GO_UNPACKED_BYTES,
        max_entries: u64::try_from(MAX_GO_ZIP_ENTRIES).unwrap_or(u64::MAX),
        max_ratio: GO_ZIP_BOMB_RATIO,
        ratio_min_unpacked: ZIP_RATIO_MIN_UNPACKED,
        max_record_bytes: 0,
    }
}

fn map_zip_error(err: Error) -> Error {
    let mapped = match err.code.as_str() {
        "pypi.zip_corrupt" | "pypi.zip_extract" => Some("go.zip_corrupt".to_string()),
        "pypi.zip_too_large" => Some("go.zip_too_large".to_string()),
        "pypi.zip_unsafe_entry" => Some("go.zip_unsafe_entry".to_string()),
        _ => None,
    };
    match mapped {
        Some(code) => Error::operational(code, err.message),
        None => err,
    }
}

fn read_module_files(
    host: &Host<'_>,
    unpack: &Path,
    extracted: &zip::ExtractedZip,
    module: &str,
    version: &str,
) -> Result<Vec<(String, Vec<u8>)>> {
    let root = format!("{module}@{version}");
    let prefix = format!("{root}/");
    for dir in &extracted.directories {
        if dir != &root && !dir.starts_with(&prefix) {
            return Err(Error::operational(
                "go.zip_corrupt",
                format!("module zip path {dir} is missing the {root}/ prefix"),
            ));
        }
    }
    let mut files = Vec::with_capacity(extracted.files.len());
    for file in &extracted.files {
        let Some(rel) = file.path.strip_prefix(&prefix) else {
            return Err(Error::operational(
                "go.zip_corrupt",
                format!(
                    "module zip path {} is missing the {root}/ prefix",
                    file.path
                ),
            ));
        };
        if rel.is_empty() {
            return Err(Error::operational(
                "go.zip_corrupt",
                format!("module zip path {} is missing a file name", file.path),
            ));
        }
        let bytes = host
            .fs
            .read(&join_rel(unpack, &file.path))
            .map_err(|err| Error::from_io("go.zip_corrupt", err))?;
        files.push((rel.to_string(), bytes));
    }
    Ok(files)
}

fn verify_zip_hash(item: &PlanItem, files: &[(String, Vec<u8>)]) -> Result<()> {
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect();
    let got = compute_go_dirhash_h1(&item.module, &item.version, &refs)?;
    if got.as_str() != item.zip_hash.as_str() {
        return Err(sum_mismatch(format!(
            "{}@{} zip h1 does not match go.sum",
            item.module, item.version
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn materialize(
    host: &Host<'_>,
    commit: &Path,
    escaped_module: &str,
    escaped_version: &str,
    files: &[(String, Vec<u8>)],
    info: &[u8],
    mod_bytes: &[u8],
    zip_hash: &str,
) -> Result<()> {
    let module_rel = go_module_dir_rel(escaped_module, escaped_version);
    for (name, bytes) in files {
        let rel = format!("{module_rel}/{name}");
        write_bytes(host, &join_rel(commit, &rel), bytes)?;
    }
    write_bytes(
        host,
        &join_rel(
            commit,
            &go_download_cache_rel(escaped_module, escaped_version, "info"),
        ),
        info,
    )?;
    write_bytes(
        host,
        &join_rel(
            commit,
            &go_download_cache_rel(escaped_module, escaped_version, "mod"),
        ),
        mod_bytes,
    )?;
    let ziphash = format!("{zip_hash}\n");
    write_bytes(
        host,
        &join_rel(
            commit,
            &go_download_cache_rel(escaped_module, escaped_version, "ziphash"),
        ),
        ziphash.as_bytes(),
    )?;
    host.fs
        .sync_dir(commit)
        .map_err(|err| Error::from_io("go.store_commit", err))?;
    Ok(())
}

fn join_rel(root: &Path, rel: &str) -> PathBuf {
    let mut out = root.to_path_buf();
    for part in rel.split('/') {
        if !part.is_empty() {
            out.push(part);
        }
    }
    out
}

fn write_bytes(host: &Host<'_>, path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        host.fs
            .create_dir_all(parent)
            .map_err(|err| Error::from_io("go.store_commit", err))?;
    }
    let mut writer = host
        .fs
        .create_writer(path, FileMode::Private)
        .map_err(|err| Error::from_io("go.store_commit", err))?;
    writer
        .write_all(bytes)
        .map_err(|err| Error::from_io("go.store_commit", err))?;
    drop(writer);
    host.fs
        .sync_file(path)
        .map_err(|err| Error::from_io("go.store_commit", err))?;
    Ok(())
}

fn check_go_url(raw: &str, allowed_hosts: &[String]) -> Result<RegistryUrl> {
    let url = match RegistryUrl::parse(raw) {
        Ok(url) => url,
        Err(err) if err.code == "registry.tls_required" => {
            return Err(Error::operational("go.host_disallowed", err.message));
        }
        Err(err) => return Err(err),
    };
    if !host_allowed(url.host(), allowed_hosts) {
        return Err(Error::operational(
            "go.host_disallowed",
            format!("{} is not an allowed Go proxy host", url.host()),
        ));
    }
    Ok(url)
}

fn host_allowed(host: &str, allowed_hosts: &[String]) -> bool {
    let lower = host.to_ascii_lowercase();
    !lower.is_empty()
        && (is_loopback(&lower)
            || allowed_hosts
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(&lower)))
}

fn sum_mismatch(message: impl Into<String>) -> Error {
    Error::operational("go.sum_mismatch", message)
}

fn next_seq() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    SEQ.fetch_add(1, Ordering::Relaxed)
}

struct StagingGuard<'a> {
    fs: &'a dyn Fs,
    part: PathBuf,
    unpack: PathBuf,
    commit: PathBuf,
}

impl Drop for StagingGuard<'_> {
    fn drop(&mut self) {
        if !self.part.as_os_str().is_empty() {
            let _ = self.fs.remove_file(&self.part);
        }
        if !self.unpack.as_os_str().is_empty() {
            let _ = self.fs.remove_dir_all(&self.unpack);
        }
        if !self.commit.as_os_str().is_empty() {
            let _ = self.fs.remove_dir_all(&self.commit);
        }
    }
}

fn commit_store(host: &Host<'_>, from: &Path, to: &Path) -> Result<()> {
    if let Some(parent) = to.parent() {
        host.fs
            .create_dir_all(parent)
            .map_err(|err| Error::from_io("go.store_commit", err))?;
    }
    if host.fs.metadata(to).is_ok() {
        let trash_name = format!(
            ".trash-{}-{}",
            to.file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("mod"),
            xqua_os::random_16_hex()
                .map_err(|err| Error::operational("go.staging", err.to_string()))?
        );
        let trash = to.with_file_name(trash_name);
        host.fs
            .rename(to, &trash)
            .map_err(|err| Error::from_io("go.store_commit", err))?;
        if let Err(err) = host.fs.rename(from, to) {
            let _ = host.fs.rename(&trash, to);
            return Err(Error::from_io("go.store_commit", err));
        }
        let _ = host.fs.remove_dir_all(&trash);
    } else if let Err(err) = host.fs.rename(from, to) {
        return Err(Error::from_io("go.store_commit", err));
    }
    if let Some(parent) = to.parent() {
        host.fs
            .sync_dir(parent)
            .map_err(|err| Error::from_io("go.store_commit", err))?;
    }
    Ok(())
}

enum Attempt<T> {
    Ok(T),
    Retry(Error),
    Fail(Error),
}

fn with_retries<T>(
    host: &Host<'_>,
    net: &NetworkConfig,
    mut op: impl FnMut() -> Attempt<T>,
) -> Result<T> {
    let attempts = net.retries.clamp(1, 3);
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        match op() {
            Attempt::Ok(value) => return Ok(value),
            Attempt::Fail(error) => return Err(error),
            Attempt::Retry(error) => {
                if attempt >= attempts {
                    return Err(error);
                }
                wait_backoff(host.clock, attempt);
            }
        }
    }
}

fn wait_backoff(clock: &dyn Clock, failed_attempt: u32) {
    let shift = failed_attempt.saturating_sub(1).min(16);
    let ms = 100u64.saturating_mul(1u64 << shift);
    let start = clock.mono_ns();
    std::thread::sleep(Duration::from_millis(ms));
    let elapsed = clock.mono_ns().saturating_sub(start);
    let need = ms.saturating_mul(1_000_000);
    if elapsed < need {
        let rest_ms = need.saturating_sub(elapsed).div_ceil(1_000_000).min(30_000);
        std::thread::sleep(Duration::from_millis(rest_ms));
    }
}

fn fetch_attempt(
    net: &NetworkConfig,
    transport: &Arc<dyn Transport>,
    url: &RegistryUrl,
    cap: u64,
    too_large_code: &str,
) -> Attempt<Vec<u8>> {
    let response = match transport::attempt(transport, url, &[], net.request_timeout) {
        Ok(response) => response,
        Err(error) => {
            return if transport::retryable_error(&error) {
                Attempt::Retry(error)
            } else {
                Attempt::Fail(error)
            };
        }
    };
    let status = response.status;
    if matches!(status, 429 | 502 | 503 | 504) {
        return Attempt::Retry(Error::operational(
            "registry.http",
            format!("{url} returned {status}"),
        ));
    }
    if (300..400).contains(&status) {
        return Attempt::Fail(Error::operational(
            "registry.redirect_refused",
            format!("{url} returned {status}"),
        ));
    }
    if status != 200 {
        return Attempt::Fail(Error::operational(
            "registry.http",
            format!("{url} returned {status}"),
        ));
    }
    pull_body(response.body, cap, too_large_code)
}

fn pull_body(body: Box<dyn Read + Send>, cap: u64, too_large_code: &str) -> Attempt<Vec<u8>> {
    let mut limited = body.take(cap.saturating_add(1));
    let mut out = Vec::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match limited.read(&mut buf) {
            Ok(0) => break,
            Ok(read) => {
                if out.len() as u64 + read as u64 > cap {
                    return Attempt::Fail(Error::operational(
                        too_large_code,
                        format!("response exceeds {cap} bytes"),
                    ));
                }
                out.extend_from_slice(&buf[..read]);
            }
            Err(err) => {
                return Attempt::Retry(Error::operational("registry.transport", err.to_string()));
            }
        }
    }
    Attempt::Ok(out)
}

fn download(
    env: &FetchEnv<'_, '_>,
    url: &RegistryUrl,
    cap: u64,
    too_large_code: &str,
) -> Result<Vec<u8>> {
    with_retries(env.host, env.net, || {
        fetch_attempt(env.net, env.transport, url, cap, too_large_code)
    })
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, io::Cursor, sync::Mutex};

    use xqua_eco_go::{
        compute_go_dirhash_h1, compute_go_mod_h1, go_lock_file_stem, go_package_key,
    };
    use xqua_home::MapEnv;
    use xqua_os::{Error, Host};

    use super::*;
    use crate::HttpResponse;

    const KNOWN_MOD: &[u8] = b"module example.com/foo\n";
    const KNOWN_GO: &[u8] = b"package foo\n";
    const KNOWN_MOD_H1: &str = "h1:tJ2YS1a8pyA3nrypRdbsq6Ias2I/0YUVbjNBUoLstcw=";
    const KNOWN_ZIP_H1: &str = "h1:TjoAHzMBTq3LSRC/uB7o3W0tGGhoUfIEUG8Dx1s1hkY=";
    const DUMMY_H1: &str = "h1:ERERERERERERERERERERERERERERERERERERERERERE=";
    const PROXY: &str = "http://127.0.0.1:9";

    fn test_home(tag: &str) -> (Home, Host<'static>) {
        let root = xqua_test_support::home(tag);
        let host = Host::real();
        let env = MapEnv::new().with_var("XQUA_HOME", root.to_string_lossy().into_owned());
        let home = Home::resolve(&env, &host).expect("resolve");
        home.ensure(&host).expect("ensure");
        (home, host)
    }

    fn options(offline: bool) -> GoFetchOptions {
        GoFetchOptions {
            offline,
            proxy_url: Some(PROXY.to_string()),
            ..GoFetchOptions::default()
        }
    }

    fn request(module: &str, version: &str, zip_hash: &str, mod_hash: &str) -> GoModuleRequest {
        GoModuleRequest {
            module: module.to_string(),
            version: version.to_string(),
            zip_hash: zip_hash.to_string(),
            mod_hash: mod_hash.to_string(),
        }
    }

    struct MapTransport {
        routes: BTreeMap<String, Vec<u8>>,
        seen: Mutex<Vec<String>>,
    }

    impl Transport for MapTransport {
        fn get(&self, url: &RegistryUrl, _headers: &[(String, String)]) -> Result<HttpResponse> {
            self.seen.lock().expect("seen").push(url.path().to_string());
            let body = self
                .routes
                .iter()
                .filter(|(suffix, _)| url.path().ends_with(suffix.as_str()))
                .max_by_key(|(suffix, _)| suffix.len())
                .map(|(_, body)| body.clone());
            match body {
                Some(body) => Ok(HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: Box::new(Cursor::new(body)),
                }),
                None => Ok(HttpResponse {
                    status: 404,
                    headers: Vec::new(),
                    body: Box::new(Cursor::new(Vec::new())),
                }),
            }
        }
    }

    struct Boom;

    impl Transport for Boom {
        fn get(&self, url: &RegistryUrl, _headers: &[(String, String)]) -> Result<HttpResponse> {
            Err(Error::operational(
                "registry.transport",
                format!("unexpected fetch {url}"),
            ))
        }
    }

    struct Entry {
        name: Vec<u8>,
        crc: u32,
        payload: Vec<u8>,
    }

    fn crc32_ieee(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    fn push_u16(buf: &mut Vec<u8>, value: u16) {
        buf.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u32(buf: &mut Vec<u8>, value: u32) {
        buf.extend_from_slice(&value.to_le_bytes());
    }

    fn build_zip(entries: &[Entry]) -> Vec<u8> {
        let mut local = Vec::new();
        let mut central = Vec::new();
        for entry in entries {
            let offset = u32::try_from(local.len()).expect("offset");
            push_u32(&mut local, 0x0403_4b50);
            push_u16(&mut local, 20);
            push_u16(&mut local, 0);
            push_u16(&mut local, 0);
            push_u16(&mut local, 0);
            push_u16(&mut local, 0);
            push_u32(&mut local, entry.crc);
            push_u32(&mut local, entry.payload.len() as u32);
            push_u32(&mut local, entry.payload.len() as u32);
            push_u16(&mut local, entry.name.len() as u16);
            push_u16(&mut local, 0);
            local.extend_from_slice(&entry.name);
            local.extend_from_slice(&entry.payload);

            push_u32(&mut central, 0x0201_4b50);
            push_u16(&mut central, 20);
            push_u16(&mut central, 20);
            push_u16(&mut central, 0);
            push_u16(&mut central, 0);
            push_u16(&mut central, 0);
            push_u16(&mut central, 0);
            push_u32(&mut central, entry.crc);
            push_u32(&mut central, entry.payload.len() as u32);
            push_u32(&mut central, entry.payload.len() as u32);
            push_u16(&mut central, entry.name.len() as u16);
            push_u16(&mut central, 0);
            push_u16(&mut central, 0);
            push_u16(&mut central, 0);
            push_u16(&mut central, 0);
            push_u32(&mut central, 0);
            push_u32(&mut central, offset);
            central.extend_from_slice(&entry.name);
        }
        let cd_offset = local.len() as u32;
        let cd_size = central.len() as u32;
        let mut out = local;
        out.extend_from_slice(&central);
        push_u32(&mut out, 0x0605_4b50);
        push_u16(&mut out, 0);
        push_u16(&mut out, 0);
        push_u16(&mut out, entries.len() as u16);
        push_u16(&mut out, entries.len() as u16);
        push_u32(&mut out, cd_size);
        push_u32(&mut out, cd_offset);
        push_u16(&mut out, 0);
        out
    }

    fn module_zip(prefix: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
        let entries = files
            .iter()
            .map(|(rel, data)| Entry {
                name: format!("{prefix}/{rel}").into_bytes(),
                crc: crc32_ieee(data),
                payload: data.to_vec(),
            })
            .collect::<Vec<_>>();
        build_zip(&entries)
    }

    fn info_json(version: &str) -> Vec<u8> {
        format!(r#"{{"Version":"{version}","Time":"2020-01-02T03:04:05Z"}}"#).into_bytes()
    }

    fn routes(
        module_escaped: &str,
        version: &str,
        mod_bytes: &[u8],
        zip_bytes: &[u8],
    ) -> MapTransport {
        let stem = format!("{module_escaped}/@v/{version}");
        let mut map = BTreeMap::new();
        map.insert(format!("{stem}.info"), info_json(version));
        map.insert(format!("{stem}.mod"), mod_bytes.to_vec());
        map.insert(format!("{stem}.zip"), zip_bytes.to_vec());
        MapTransport {
            routes: map,
            seen: Mutex::new(Vec::new()),
        }
    }

    fn known_zip() -> Vec<u8> {
        module_zip(
            "example.com/foo@v1.2.3",
            &[("go.mod", KNOWN_MOD), ("foo.go", KNOWN_GO)],
        )
    }

    fn no_go_staging(host: &Host<'_>, home: &Home) -> bool {
        host.fs
            .read_dir(&home.cas_tmp())
            .unwrap_or_default()
            .iter()
            .all(|entry| !entry.name.starts_with("go-"))
    }

    #[test]
    fn lock_stem_is_go_crate_lock() {
        let (home, _host) = test_home("go-lock-shape");
        let stem = go_lock_file_stem("example.com/foo", "v1.2.3");
        assert_eq!(stem.len(), 32);
        assert!(stem.chars().all(|c| c.is_ascii_hexdigit()));
        let lock = go_pkg_lock(&home, "example.com/foo", "v1.2.3");
        assert!(
            lock.ends_with(format!("registry/locks/crate/go-{stem}.lock")),
            "{}",
            lock.display()
        );
        let key = go_package_key("example.com/foo", "v1.2.3");
        assert!(go_store_dir(&home, &key).ends_with(format!("store/go/{key}")));
        assert_eq!(
            go_module_dir_rel("example.com/!azure/mod", "v1.0.0"),
            "example.com/!azure/mod@v1.0.0"
        );
        assert_eq!(
            go_download_cache_rel("example.com/!azure/mod", "v1.0.0", "ziphash"),
            "cache/download/example.com/!azure/mod/@v/v1.0.0.ziphash"
        );
    }

    #[test]
    fn known_h1_fetch_commits_store_and_offline_hits() {
        let (home, host) = test_home("go-fetch-hit");
        let transport = Arc::new(routes("example.com/foo", "v1.2.3", KNOWN_MOD, &known_zip()));
        let report = fetch_go_with_transport(
            &host,
            &home,
            &[request(
                "example.com/foo",
                "v1.2.3",
                KNOWN_ZIP_H1,
                KNOWN_MOD_H1,
            )],
            &options(false),
            transport.clone(),
        )
        .expect("fetch");
        assert_eq!(report.downloaded, 1);
        assert_eq!(report.cached, 0);
        let got = &report.modules[0];
        assert!(!got.cached);
        assert_eq!(got.store_path, go_store_dir(&home, &got.record.pkg_key));
        let tree = join_rel(
            &got.store_path,
            &go_module_dir_rel("example.com/foo", "v1.2.3"),
        );
        assert_eq!(
            host.fs.read(&tree.join("foo.go")).expect("foo.go"),
            KNOWN_GO
        );
        assert_eq!(
            host.fs.read(&tree.join("go.mod")).expect("go.mod"),
            KNOWN_MOD
        );
        let ziphash = join_rel(
            &got.store_path,
            &go_download_cache_rel("example.com/foo", "v1.2.3", "ziphash"),
        );
        assert_eq!(
            host.fs.read(&ziphash).expect("ziphash"),
            format!("{KNOWN_ZIP_H1}\n").as_bytes()
        );
        let mod_cache = join_rel(
            &got.store_path,
            &go_download_cache_rel("example.com/foo", "v1.2.3", "mod"),
        );
        assert_eq!(host.fs.read(&mod_cache).expect("mod"), KNOWN_MOD);
        let info = join_rel(
            &got.store_path,
            &go_download_cache_rel("example.com/foo", "v1.2.3", "info"),
        );
        assert!(
            host.fs
                .read(&info)
                .expect("info")
                .windows(6)
                .any(|window| window == b"v1.2.3")
        );
        assert!(go_record_path(&home, &got.record.pkg_key).is_file());
        assert!(no_go_staging(&host, &home));
        let seen = transport.seen.lock().expect("seen").clone();
        assert!(seen.iter().any(|path| path.ends_with(".info")));
        assert!(seen.iter().any(|path| path.ends_with(".mod")));
        assert!(seen.iter().any(|path| path.ends_with(".zip")));
        let zip_at = seen
            .iter()
            .position(|path| path.ends_with(".zip"))
            .expect("zip");
        let mod_at = seen
            .iter()
            .position(|path| path.ends_with(".mod"))
            .expect("mod");
        assert!(mod_at < zip_at);

        let second = fetch_go_with_transport(
            &host,
            &home,
            &[request(
                "example.com/foo",
                "v1.2.3",
                KNOWN_ZIP_H1,
                KNOWN_MOD_H1,
            )],
            &options(true),
            Arc::new(Boom),
        )
        .expect("offline hit");
        assert_eq!(second.downloaded, 0);
        assert_eq!(second.cached, 1);
        assert!(second.modules[0].cached);
    }

    #[test]
    fn zip_h1_mismatch_rejects_and_skips_commit() {
        let (home, host) = test_home("go-fetch-zip-mismatch");
        let transport = Arc::new(routes("example.com/foo", "v1.2.3", KNOWN_MOD, &known_zip()));
        let err = fetch_go_with_transport(
            &host,
            &home,
            &[request("example.com/foo", "v1.2.3", DUMMY_H1, KNOWN_MOD_H1)],
            &options(false),
            transport,
        )
        .expect_err("zip mismatch");
        assert_eq!(err.code, "go.sum_mismatch");
        let key = go_package_key("example.com/foo", "v1.2.3");
        assert!(!go_store_dir(&home, &key).exists());
        assert!(!go_record_path(&home, &key).exists());
        assert!(no_go_staging(&host, &home));
        assert_ne!(KNOWN_ZIP_H1, DUMMY_H1);
    }

    #[test]
    fn mod_h1_mismatch_rejects_before_zip() {
        let (home, host) = test_home("go-fetch-mod-mismatch");
        let transport = Arc::new(routes("example.com/foo", "v1.2.3", KNOWN_MOD, &known_zip()));
        let err = fetch_go_with_transport(
            &host,
            &home,
            &[request("example.com/foo", "v1.2.3", KNOWN_ZIP_H1, DUMMY_H1)],
            &options(false),
            transport.clone(),
        )
        .expect_err("mod mismatch");
        assert_eq!(err.code, "go.sum_mismatch");
        let seen = transport.seen.lock().expect("seen");
        assert!(seen.iter().any(|path| path.ends_with(".mod")));
        assert!(seen.iter().all(|path| !path.ends_with(".zip")));
        let key = go_package_key("example.com/foo", "v1.2.3");
        assert!(!go_store_dir(&home, &key).exists());
        assert!(no_go_staging(&host, &home));
    }

    #[test]
    fn offline_miss_does_not_touch_transport() {
        let (home, host) = test_home("go-fetch-offline-miss");
        let err = fetch_go_with_transport(
            &host,
            &home,
            &[request(
                "example.com/foo",
                "v1.2.3",
                KNOWN_ZIP_H1,
                KNOWN_MOD_H1,
            )],
            &options(true),
            Arc::new(Boom),
        )
        .expect_err("offline miss");
        assert_eq!(err.code, "registry.offline_miss");
        assert!(!home.path("store/go").exists());
    }

    #[test]
    fn bang_upper_escape_is_used_in_proxy_url_and_store() {
        let (home, host) = test_home("go-fetch-bang");
        let module = "example.com/Azure/mod";
        let version = "v1.0.0";
        let mod_bytes = b"module example.com/Azure/mod\n";
        let go_bytes = b"package mod\n";
        let zip = module_zip(
            "example.com/Azure/mod@v1.0.0",
            &[("go.mod", mod_bytes), ("mod.go", go_bytes)],
        );
        let mod_hash = compute_go_mod_h1(mod_bytes);
        let zip_hash = compute_go_dirhash_h1(
            module,
            version,
            &[
                ("go.mod", mod_bytes.as_slice()),
                ("mod.go", go_bytes.as_slice()),
            ],
        )
        .expect("hash");
        let escaped = "example.com/!azure/mod";
        let transport = Arc::new(routes(escaped, version, mod_bytes, &zip));
        let report = fetch_go_with_transport(
            &host,
            &home,
            &[request(
                module,
                version,
                zip_hash.as_str(),
                mod_hash.as_str(),
            )],
            &options(false),
            transport.clone(),
        )
        .expect("fetch");
        let seen = transport.seen.lock().expect("seen").clone();
        assert!(
            seen.iter()
                .any(|path| path.ends_with("/example.com/!azure/mod/@v/v1.0.0.zip")),
            "{seen:?}"
        );
        assert!(seen.iter().all(|path| !path.contains("/Azure/")));
        let store = &report.modules[0].store_path;
        let tree = join_rel(store, &go_module_dir_rel(escaped, version));
        assert_eq!(
            host.fs.read(&tree.join("mod.go")).expect("mod.go"),
            go_bytes
        );
        assert!(tree.ends_with("example.com/!azure/mod@v1.0.0"));
        let bad = fetch_go_with_transport(
            &host,
            &home,
            &[request(
                "example.com/!azure/mod",
                version,
                zip_hash.as_str(),
                mod_hash.as_str(),
            )],
            &options(false),
            Arc::new(Boom),
        )
        .expect_err("escaped input");
        assert_eq!(bad.code, "go.mod_invalid");
    }

    #[test]
    fn missing_zip_prefix_is_corrupt() {
        let (home, host) = test_home("go-fetch-prefix");
        let zip = module_zip("other", &[("go.mod", KNOWN_MOD)]);
        let transport = Arc::new(routes("example.com/foo", "v1.2.3", KNOWN_MOD, &zip));
        let err = fetch_go_with_transport(
            &host,
            &home,
            &[request(
                "example.com/foo",
                "v1.2.3",
                KNOWN_ZIP_H1,
                KNOWN_MOD_H1,
            )],
            &options(false),
            transport,
        )
        .expect_err("prefix");
        assert_eq!(err.code, "go.zip_corrupt");
        assert!(!go_store_dir(&home, &go_package_key("example.com/foo", "v1.2.3")).exists());
    }

    #[test]
    fn disallowed_proxy_host_fails_closed() {
        let (home, host) = test_home("go-fetch-host");
        let err = fetch_go_with_transport(
            &host,
            &home,
            &[request("example.com/foo", "v1.2.3", DUMMY_H1, DUMMY_H1)],
            &GoFetchOptions {
                offline: false,
                proxy_url: Some("https://evil.example".to_string()),
                ..GoFetchOptions::default()
            },
            Arc::new(Boom),
        )
        .expect_err("host");
        assert_eq!(err.code, "go.host_disallowed");
        let http = fetch_go_with_transport(
            &host,
            &home,
            &[request("example.com/foo", "v1.2.3", DUMMY_H1, DUMMY_H1)],
            &GoFetchOptions {
                offline: false,
                proxy_url: Some("http://evil.example".to_string()),
                ..GoFetchOptions::default()
            },
            Arc::new(Boom),
        )
        .expect_err("http");
        assert_eq!(http.code, "go.host_disallowed");
    }

    #[test]
    fn retain_root_lists_cas_tree_and_no_retain_omits_it() {
        let req = request("example.com/foo", "v1.2.3", KNOWN_ZIP_H1, KNOWN_MOD_H1);
        let transport = || -> std::sync::Arc<dyn crate::Transport> {
            std::sync::Arc::new(routes("example.com/foo", "v1.2.3", KNOWN_MOD, &known_zip()))
        };

        let (home, host) = test_home("go-fetch-retain");
        let report = fetch_go_with_transport(
            &host,
            &home,
            std::slice::from_ref(&req),
            &options(false),
            transport(),
        )
        .expect("retain");
        let root_id = xqua_eco_go::go_lock_root_id(&[report.modules[0].record.pkg_key.as_str()]);
        let root = home.path("state/roots").join(format!("fetch-go-{root_id}"));
        assert!(root.is_file(), "{}", root.display());
        assert_cas_trees(&host, &home, &root);

        let (home, host) = test_home("go-fetch-no-retain");
        let opts = GoFetchOptions {
            retain: false,
            ..options(false)
        };
        fetch_go_with_transport(&host, &home, std::slice::from_ref(&req), &opts, transport())
            .expect("no retain");
        assert!(roots_with_prefix(&home, "fetch-go-").is_empty());
        assert!(cas_tree_files(&home) > 0);

        let (home, host) = test_home("go-fetch-scope");
        let _scope = go_retain_scope(false);
        fetch_go_with_transport(&host, &home, &[req], &options(false), transport()).expect("scope");
        assert!(roots_with_prefix(&home, "fetch-go-").is_empty());
        assert!(cas_tree_files(&home) > 0);
    }

    fn assert_cas_trees(host: &Host<'_>, home: &Home, root: &std::path::Path) {
        let cas = xqua_cas::Cas::new(home, host);
        let bytes = host.fs.read(root).expect("root bytes");
        let value: serde_json::Value = serde_json::from_slice(&bytes).expect("root json");
        let keys = value
            .get("keys")
            .and_then(serde_json::Value::as_array)
            .expect("keys");
        assert!(!keys.is_empty());
        for key in keys {
            let text = key.as_str().expect("key");
            assert!(cas.key_exists(text).expect("exists"), "{text}");
            let parsed = xqua_cas::TreeHash::parse(text.to_string()).expect("tree");
            cas.get_tree(&parsed).expect("tree bytes");
        }
    }

    fn roots_with_prefix(home: &Home, prefix: &str) -> Vec<std::path::PathBuf> {
        let dir = home.path("state/roots");
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return Vec::new();
        };
        entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(prefix))
            })
            .collect()
    }

    fn cas_tree_files(home: &Home) -> usize {
        fn walk(dir: &std::path::Path, count: &mut usize) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, count);
                } else {
                    *count += 1;
                }
            }
        }
        let mut count = 0;
        walk(&home.path("cas/trees"), &mut count);
        count
    }
}
