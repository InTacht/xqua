//! Hermetic PyPI wheel fetch.
//!
//! A pinned wheel comes from a direct file URL or the PEP 691 Simple API
//! (JSON, HTML href fallback). The body is SHA-256 checked, extracted with
//! [`extract_wheel_zip`](crate::zip::extract_wheel_zip) so `.dist-info/RECORD`
//! matches the ZIP 1:1, then renamed atomically onto
//! `store/pypi/<canonical>/<version>/<py_pkg_key>`.
//!
//! [`pypi_pkg_lock`] is `registry/locks/crate/pypi-<stem>.lock` (rank 15).
//! The stem is [`pypi_lock_file_stem`]. Simple index reads take rank 24 and
//! drop it before the wheel bytes are downloaded. Retry is `100ms * 2^(n-1)`
//! on `host.clock`, at most 3 attempts, and only for HTTP 429/502/503/504 or
//! a transient transport error. HTTP 400/401/403/404 and
//! `pypi.checksum_mismatch` fail on the first response.
//!
//! After the wheel is in `store/pypi`, the unpacked tree is published into
//! the CAS. Rank 15 stays held: it is below the publish ranks, so
//! the order is `15 -> 24 (drop) -> 20s -> 29s -> drop 20s -> 50/60 -> 40x`.
//! `options.retain` (the default) writes that tree digest to
//! `state/roots/fetch-pypi-<root_id>`. `--no-retain` sets `retain` false, or
//! [`pypi_retain_scope`] on the calling thread, and skips the root.

use std::{
    cell::Cell,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use xqua_cas::canonical_json;
use xqua_eco_python::{
    CanonicalPyName, PypiIntegrity, parse_pypi_integrity, py_lock_root_id, pypi_lock_file_stem,
    pypi_package_key,
};
use xqua_home::Home;
use xqua_os::{Clock, Error, FileMode, Fs, Host, LockMode, Result, atomic_write, lock_with};

use crate::{
    cache::{CacheStore, sanitize_host},
    extract::{self, StagedCrate, StagedFile},
    fetch::{acquire_publish_gate, insert_root_tree},
    registry_url::{RegistryUrl, is_loopback},
    transport::{self, NetworkConfig, Transport, UreqTransport},
    zip::{self, ZipLimits},
};

/// Simple index body cap (`32 MiB`).
pub const MAX_PYPI_SIMPLE_BYTES: u64 = 32 * 1024 * 1024;

/// One wheel to fetch. `url` skips the Simple API when it is already known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PypiWheelRequest {
    /// Raw project name. Parsed with [`CanonicalPyName`].
    pub name: String,
    /// Locked version. A single path segment.
    pub version: String,
    /// Wheel filename, ending in `.whl`.
    pub filename: String,
    /// Direct wheel URL. `None` resolves `filename` from the Simple API.
    pub url: Option<String>,
    /// Pinned SHA-256.
    pub integrity: PypiIntegrity,
}

/// Fetch policy for [`fetch_pypi`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PypiFetchOptions {
    /// Fail with `registry.offline_miss` when the wheel is not already stored.
    pub offline: bool,
    /// Ignore a fresh Simple API cache entry.
    pub refresh: bool,
    /// Override `[registry.pypi].default_url`.
    pub simple_url: Option<String>,
    /// Write `state/roots/fetch-pypi-<root_id>` after the CAS publish.
    /// `--no-retain` sets this false. The default is true.
    pub retain: bool,
}

impl Default for PypiFetchOptions {
    fn default() -> Self {
        Self {
            offline: false,
            refresh: false,
            simple_url: None,
            retain: true,
        }
    }
}

thread_local! {
    static PYPI_RETAIN: Cell<Option<bool>> = const { Cell::new(None) };
}

/// Calling-thread override for [`PypiFetchOptions::retain`].
///
/// `xqua fetch --no-retain` uses this because `xqua_engine::fetch_py` builds
/// options with [`PypiFetchOptions::default`] (`retain: true`). The override
/// ends when the guard drops.
#[must_use = "the retain override ends when this guard drops"]
pub struct PypiRetainScope {
    prev: Option<bool>,
}

impl Drop for PypiRetainScope {
    fn drop(&mut self) {
        PYPI_RETAIN.with(|slot| slot.set(self.prev));
    }
}

/// Force wheel-fetch retention for this thread until the guard drops.
pub fn pypi_retain_scope(retain: bool) -> PypiRetainScope {
    let prev = PYPI_RETAIN.with(|slot| slot.get());
    PYPI_RETAIN.with(|slot| slot.set(Some(retain)));
    PypiRetainScope { prev }
}

fn effective_retain(options: &PypiFetchOptions) -> bool {
    PYPI_RETAIN.with(|slot| slot.get().unwrap_or(options.retain))
}

/// JSON record at `registry/pypi/records/<pkg_key>.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PypiPackageRecord {
    /// Schema version.
    pub v: u32,
    /// [`pypi_package_key`].
    pub pkg_key: String,
    /// PEP 503 canonical name.
    pub name: String,
    /// Locked version.
    pub version: String,
    /// Wheel filename.
    pub filename: String,
    /// `sha256:<64 hex>`.
    pub integrity: String,
    /// Home-relative store directory, slash separated.
    pub store_rel: String,
}

/// One committed or cache-hit wheel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PypiFetchedWheel {
    /// Package record.
    pub record: PypiPackageRecord,
    /// Absolute store directory.
    pub store_path: PathBuf,
    /// True when the store and record were already present.
    pub cached: bool,
}

/// Summary of one [`fetch_pypi`] call.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PypiFetchReport {
    /// Wheels in canonical `(name, version, filename)` order.
    pub wheels: Vec<PypiFetchedWheel>,
    /// Wheels downloaded on this call.
    pub downloaded: usize,
    /// Wheels served from the store.
    pub cached: usize,
}

/// Rank-15 per-wheel lock: `registry/locks/crate/pypi-<stem>.lock`.
///
/// Rank 21 stays on `build/py/envs/locks`. This fetch does not take it.
pub fn pypi_pkg_lock(home: &Home, normalized_name: &str, version: &str, filename: &str) -> PathBuf {
    let stem = pypi_lock_file_stem(normalized_name, version, filename);
    home.path("registry/locks/crate")
        .join(format!("pypi-{stem}.lock"))
}

/// `store/pypi/<canonical>/<version>/<py_pkg_key>`.
pub fn pypi_store_dir(home: &Home, canonical: &str, version: &str, pkg_key: &str) -> PathBuf {
    home.path("store/pypi")
        .join(canonical)
        .join(version)
        .join(pkg_key)
}

/// `registry/pypi/records/<pkg_key>.json`.
pub fn pypi_record_path(home: &Home, pkg_key: &str) -> PathBuf {
    home.path("registry/pypi")
        .join("records")
        .join(format!("{pkg_key}.json"))
}

/// Fetch `requests` with the production TLS transport.
pub fn fetch_pypi(
    host: &Host<'_>,
    home: &Home,
    requests: &[PypiWheelRequest],
    options: &PypiFetchOptions,
) -> Result<PypiFetchReport> {
    let config = home.config(host)?;
    let net = network(&config, options);
    let transport: Arc<dyn Transport> = Arc::new(UreqTransport::new(&net));
    execute(
        host,
        home,
        requests,
        options,
        &config.registry_pypi.allowed_hosts,
        &net,
        transport,
    )
}

/// Same pipeline as [`fetch_pypi`] over an injected [`Transport`].
pub fn fetch_pypi_with_transport(
    host: &Host<'_>,
    home: &Home,
    requests: &[PypiWheelRequest],
    options: &PypiFetchOptions,
    transport: Arc<dyn Transport>,
) -> Result<PypiFetchReport> {
    let config = home.config(host)?;
    let net = network(&config, options);
    execute(
        host,
        home,
        requests,
        options,
        &config.registry_pypi.allowed_hosts,
        &net,
        transport,
    )
}

fn network(config: &xqua_home::Config, options: &PypiFetchOptions) -> NetworkConfig {
    let mut net = NetworkConfig::from_config(config);
    if options.offline {
        net.offline = true;
    }
    net
}

struct PlanItem {
    canonical: String,
    version: String,
    filename: String,
    url: Option<String>,
    integrity: PypiIntegrity,
    pkg_key: String,
}

struct FetchEnv<'a, 'h> {
    host: &'a Host<'h>,
    home: &'a Home,
    net: &'a NetworkConfig,
    allowed_hosts: &'a [String],
    transport: &'a Arc<dyn Transport>,
    options: &'a PypiFetchOptions,
    retain: bool,
    root_id: &'a str,
}

fn execute(
    host: &Host<'_>,
    home: &Home,
    requests: &[PypiWheelRequest],
    options: &PypiFetchOptions,
    allowed_hosts: &[String],
    net: &NetworkConfig,
    transport: Arc<dyn Transport>,
) -> Result<PypiFetchReport> {
    let mut plans = Vec::with_capacity(requests.len());
    for request in requests {
        plans.push(plan_item(request)?);
    }
    plans.sort_by(|left, right| {
        (&left.canonical, &left.version, &left.filename).cmp(&(
            &right.canonical,
            &right.version,
            &right.filename,
        ))
    });
    let retain = effective_retain(options);
    let root_id = if retain {
        let keys: Vec<&str> = plans.iter().map(|item| item.pkg_key.as_str()).collect();
        py_lock_root_id("pypi", &keys)
    } else {
        String::new()
    };
    let env = FetchEnv {
        host,
        home,
        net,
        allowed_hosts,
        transport: &transport,
        options,
        retain,
        root_id: &root_id,
    };
    let mut report = PypiFetchReport::default();
    for item in &plans {
        let fetched = fetch_one(&env, item)?;
        if fetched.cached {
            report.cached += 1;
        } else {
            report.downloaded += 1;
        }
        report.wheels.push(fetched);
    }
    Ok(report)
}

fn plan_item(request: &PypiWheelRequest) -> Result<PlanItem> {
    let name = CanonicalPyName::parse(&request.name)?;
    require_wheel_filename(&request.filename)?;
    require_segment(&request.version, "version")?;
    let pkg_key = pypi_package_key(
        name.as_str(),
        &request.version,
        &request.filename,
        request.integrity.sha256(),
    );
    Ok(PlanItem {
        canonical: name.as_str().to_string(),
        version: request.version.clone(),
        filename: request.filename.clone(),
        url: request.url.clone(),
        integrity: request.integrity,
        pkg_key,
    })
}

fn require_wheel_filename(filename: &str) -> Result<()> {
    require_segment(filename, "filename")?;
    if !filename.to_ascii_lowercase().ends_with(".whl") {
        return Err(Error::operational(
            "pypi.sdist_build_unsupported",
            format!("{filename} is not a wheel"),
        ));
    }
    Ok(())
}

fn require_segment(value: &str, what: &str) -> Result<()> {
    let bad = value.is_empty()
        || value == "."
        || value == ".."
        || value.bytes().any(|byte| matches!(byte, b'/' | b'\\' | 0));
    if bad {
        return Err(Error::operational(
            "pypi.zip_unsafe_entry",
            format!("unsafe {what} segment {value:?}"),
        ));
    }
    Ok(())
}

fn fetch_one(env: &FetchEnv<'_, '_>, item: &PlanItem) -> Result<PypiFetchedWheel> {
    let home = env.home.renew_lock_deadline(env.host.clock.mono_ns());
    let lock_path = pypi_pkg_lock(&home, &item.canonical, &item.version, &item.filename);
    let _wheel_lock = lock_with(
        env.host.fs,
        &lock_path,
        LockMode::Exclusive,
        home.lock_deadline_ns(),
        env.host.clock,
    )?;
    if let Some(record) = load_hit(env.host, &home, item)? {
        if env.retain {
            let store = pypi_store_dir(&home, &item.canonical, &item.version, &item.pkg_key);
            publish_fetched_tree(env, &store)?;
        }
        return Ok(fetched(record, &home, true));
    }
    if env.net.offline {
        return Err(Error::operational(
            "registry.offline_miss",
            format!(
                "{} {} {} is not in the pypi store",
                item.canonical, item.version, item.filename
            ),
        ));
    }
    let file_url = resolve_file_url(env, &home, item)?;
    let seq = next_seq();
    let pid = std::process::id();
    let cas_tmp = home.cas_tmp();
    env.host
        .fs
        .create_dir_all(&cas_tmp)
        .map_err(|err| Error::from_io("pypi.staging", err))?;
    let part = cas_tmp.join(format!("pypi-{pid}-{seq}.part"));
    let staging = cas_tmp.join(format!("pypi-unpack-{pid}-{seq}"));
    let mut guard = StagingGuard {
        fs: env.host.fs,
        part: part.clone(),
        staging: staging.clone(),
    };
    let bytes = download_wheel(env, &file_url, &part, &item.integrity)?;
    zip::extract_wheel_zip(env.host, &bytes, &staging, &ZipLimits::wheel())?;
    let store = pypi_store_dir(&home, &item.canonical, &item.version, &item.pkg_key);
    commit_store(env.host, &staging, &store)?;
    guard.staging = PathBuf::new();
    publish_fetched_tree(env, &store)?;
    let record = PypiPackageRecord {
        v: 1,
        pkg_key: item.pkg_key.clone(),
        name: item.canonical.clone(),
        version: item.version.clone(),
        filename: item.filename.clone(),
        integrity: item.integrity.as_tagged(),
        store_rel: format!(
            "store/pypi/{}/{}/{}",
            item.canonical, item.version, item.pkg_key
        ),
    };
    let record_bytes = canonical_json(&record)?;
    atomic_write(
        env.host.fs,
        &home.cas_tmp(),
        &pypi_record_path(&home, &item.pkg_key),
        &record_bytes,
        FileMode::Private,
    )
    .map_err(|err| Error::from_io("pypi.record_write", err))?;
    drop(guard);
    Ok(fetched(record, &home, false))
}

/// Publish `dir` into the CAS. Rank 15 is already held and rank 24 is not.
/// When `env.retain` is set the sequence is `20s -> 29s -> drop 20s -> 50/60 -> 40x`.
fn publish_fetched_tree(env: &FetchEnv<'_, '_>, dir: &Path) -> Result<()> {
    let staged = staged_tree(env.host, dir, "pypi.store_read")?;
    let renewed = env.home.renew_lock_deadline(env.host.clock.mono_ns());
    let gate = if env.retain {
        Some(acquire_publish_gate(env.host, &renewed)?)
    } else {
        None
    };
    let home = renewed.renew_lock_deadline(env.host.clock.mono_ns());
    let (tree, _blobs, _bytes) = extract::publish(env.host, &home, &staged)?;
    if env.retain {
        let name = format!("fetch-pypi-{}", env.root_id);
        let root_path = home.path("state/roots").join(&name);
        let root_lock = home
            .path("registry/locks/root")
            .join(format!("{name}.lock"));
        insert_root_tree(env.host, &home, &root_path, &root_lock, tree.as_str())?;
    }
    drop(gate);
    Ok(())
}

fn staged_tree(host: &Host<'_>, dir: &Path, code: &str) -> Result<StagedCrate> {
    let mut files = Vec::new();
    walk_files(host, dir, "", &mut files, code)?;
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
    code: &str,
) -> Result<()> {
    let entries = host
        .fs
        .read_dir(dir)
        .map_err(|err| Error::from_io(code, err))?;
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
            walk_files(host, &path, &rel, files, code)?;
        } else {
            let meta = host
                .fs
                .metadata(&path)
                .map_err(|err| Error::from_io(code, err))?;
            files.push(StagedFile {
                path: rel,
                size: meta.len,
                exec: false,
            });
        }
    }
    Ok(())
}

fn fetched(record: PypiPackageRecord, home: &Home, cached: bool) -> PypiFetchedWheel {
    let store_path = pypi_store_dir(home, &record.name, &record.version, &record.pkg_key);
    PypiFetchedWheel {
        record,
        store_path,
        cached,
    }
}

fn load_hit(host: &Host<'_>, home: &Home, item: &PlanItem) -> Result<Option<PypiPackageRecord>> {
    let path = pypi_record_path(home, &item.pkg_key);
    let bytes = match host.fs.read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(Error::from_io("pypi.record_read", err)),
    };
    let record: PypiPackageRecord = serde_json::from_slice(&bytes).map_err(|err| {
        Error::operational(
            "registry.malformed",
            format!("pypi record is invalid JSON: {err}"),
        )
    })?;
    if record.v != 1
        || record.pkg_key != item.pkg_key
        || record.name != item.canonical
        || record.version != item.version
        || record.filename != item.filename
        || record.integrity != item.integrity.as_tagged()
    {
        return Ok(None);
    }
    let store = pypi_store_dir(home, &item.canonical, &item.version, &item.pkg_key);
    match host.fs.metadata(&store) {
        Ok(meta) if meta.is_dir => {}
        _ => return Ok(None),
    }
    let entries = host
        .fs
        .read_dir(&store)
        .map_err(|err| Error::from_io("pypi.store_read", err))?;
    if entries.is_empty() {
        return Ok(None);
    }
    Ok(Some(record))
}

fn resolve_file_url(env: &FetchEnv<'_, '_>, home: &Home, item: &PlanItem) -> Result<RegistryUrl> {
    if let Some(url) = &item.url {
        return check_pypi_url(url, env.allowed_hosts);
    }
    let base_text = match &env.options.simple_url {
        Some(url) => url.clone(),
        None => home.config(env.host)?.registry_pypi.default_url,
    };
    let base = check_pypi_url(&base_text, env.allowed_hosts)?;
    let project = base.join(&format!("{}/", item.canonical))?;
    let body = fetch_simple(env, home, &project, &item.canonical)?;
    let raw = select_simple_file(&body, &project, &item.filename, &item.integrity)?;
    check_pypi_url(&raw, env.allowed_hosts)
}

fn fetch_simple(
    env: &FetchEnv<'_, '_>,
    home: &Home,
    project: &RegistryUrl,
    canonical: &str,
) -> Result<Vec<u8>> {
    let host_name = match project.port() {
        Some(port) => format!("{}:{port}", project.host()),
        None => project.host().to_string(),
    };
    let cache = CacheStore::new(home, env.host, &host_name);
    let body_path = home
        .path("registry/pypi")
        .join(sanitize_host(&host_name))
        .join(format!("{canonical}.simple"));
    let now = env.host.clock.wall_ms();
    if !env.options.refresh
        && let Some((body, meta)) = cache.read(&body_path)
        && cache.fresh(&meta, env.net.index_ttl_secs, now)
    {
        return Ok(body);
    }
    if env.net.offline {
        return match cache.read(&body_path) {
            Some((body, _)) => Ok(body),
            None => Err(Error::operational(
                "registry.offline_miss",
                format!("{project} is not in the pypi cache"),
            )),
        };
    }
    let lock_path = home
        .path("registry/locks/index")
        .join(format!("{}.lock", sanitize_host(&host_name)));
    let renewed = home.renew_lock_deadline(env.host.clock.mono_ns());
    let _index = lock_with(
        env.host.fs,
        &lock_path,
        LockMode::Exclusive,
        renewed.lock_deadline_ns(),
        env.host.clock,
    )?;
    if !env.options.refresh
        && let Some((body, meta)) = cache.read(&body_path)
        && cache.fresh(&meta, env.net.index_ttl_secs, now)
    {
        return Ok(body);
    }
    let headers = vec![(
        "Accept".to_string(),
        "application/vnd.pypi.simple.v1+json, text/html;q=0.01".to_string(),
    )];
    let body = with_retries(env.host, env.net, || {
        fetch_attempt(
            env.net,
            env.transport,
            project,
            &headers,
            MAX_PYPI_SIMPLE_BYTES,
            "registry.body_too_large",
        )
    })?;
    cache.store(&body_path, &body, None, None, 200, env.host.clock.wall_ms())?;
    Ok(body)
}

fn select_simple_file(
    body: &[u8],
    project: &RegistryUrl,
    filename: &str,
    integrity: &PypiIntegrity,
) -> Result<String> {
    if let Ok(value) = serde_json::from_slice::<Value>(body)
        && value.get("files").is_some()
    {
        return select_json_file(&value, project, filename, integrity);
    }
    let html = std::str::from_utf8(body).map_err(|_| {
        Error::operational(
            "registry.malformed",
            format!("{project} simple index is not UTF-8"),
        )
    })?;
    select_html_file(html, project, filename)
}

fn select_json_file(
    value: &Value,
    project: &RegistryUrl,
    filename: &str,
    integrity: &PypiIntegrity,
) -> Result<String> {
    let files = value
        .get("files")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            Error::operational(
                "registry.malformed",
                format!("{project} simple index has no files array"),
            )
        })?;
    for file in files {
        let name = file.get("filename").and_then(Value::as_str).unwrap_or("");
        if name != filename {
            continue;
        }
        if let Some(hex_text) = file
            .get("hashes")
            .and_then(|hashes| hashes.get("sha256"))
            .and_then(Value::as_str)
        {
            check_index_sha(hex_text, integrity)?;
        }
        let url = file.get("url").and_then(Value::as_str).ok_or_else(|| {
            Error::operational(
                "registry.malformed",
                format!("{project} file {filename} has no url"),
            )
        })?;
        return resolve_href(project, url);
    }
    Err(Error::operational(
        "registry.index_missing",
        format!("{project} has no file {filename}"),
    ))
}

fn select_html_file(html: &str, project: &RegistryUrl, filename: &str) -> Result<String> {
    for href in html_hrefs(html) {
        let candidate = href.split(['?', '#']).next().unwrap_or(href.as_str());
        let base_name = candidate.rsplit('/').next().unwrap_or("");
        if base_name == filename {
            return resolve_href(project, &href);
        }
    }
    Err(Error::operational(
        "registry.index_missing",
        format!("{project} has no file {filename}"),
    ))
}

fn check_index_sha(hex_text: &str, integrity: &PypiIntegrity) -> Result<()> {
    let tagged = if hex_text.starts_with("sha256:") {
        hex_text.to_string()
    } else {
        format!("sha256:{hex_text}")
    };
    let parsed = parse_pypi_integrity(&tagged).map_err(|err| {
        Error::operational(
            "registry.malformed",
            format!("simple index sha256 is invalid: {}", err.message),
        )
    })?;
    if parsed.sha256() != integrity.sha256() {
        return Err(Error::operational(
            "pypi.checksum_mismatch",
            "simple index sha256 does not match the pinned wheel",
        ));
    }
    Ok(())
}

fn resolve_href(project: &RegistryUrl, href: &str) -> Result<String> {
    let cleaned = href.trim().replace("&amp;", "&");
    let href = cleaned.split(['?', '#']).next().unwrap_or("").to_string();
    if href.contains("://") {
        return Ok(href);
    }
    if let Some(rest) = href.strip_prefix("//") {
        return Ok(format!("{}://{rest}", project.scheme()));
    }
    if let Some(path) = href.strip_prefix('/') {
        let origin = match project.port() {
            Some(port) => format!("{}://{}:{port}", project.scheme(), project.host()),
            None => format!("{}://{}", project.scheme(), project.host()),
        };
        return Ok(format!("{origin}/{path}"));
    }
    Ok(project.join(&href)?.to_string())
}

fn html_hrefs(html: &str) -> Vec<String> {
    let bytes = html.as_bytes();
    let mut out = Vec::new();
    let mut index = 0usize;
    while index + 5 < bytes.len() {
        if bytes[index..index + 5].eq_ignore_ascii_case(b"href=") {
            index += 5;
            if index >= bytes.len() {
                break;
            }
            let quote = bytes[index];
            if quote == b'"' || quote == b'\'' {
                index += 1;
                if let Some(end) = bytes[index..].iter().position(|byte| *byte == quote) {
                    let raw = String::from_utf8_lossy(&bytes[index..index + end]).into_owned();
                    out.push(raw);
                    index += end + 1;
                    continue;
                }
            }
        }
        index += 1;
    }
    out
}

fn next_seq() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    SEQ.fetch_add(1, Ordering::Relaxed)
}

struct StagingGuard<'a> {
    fs: &'a dyn Fs,
    part: PathBuf,
    staging: PathBuf,
}

impl Drop for StagingGuard<'_> {
    fn drop(&mut self) {
        if !self.part.as_os_str().is_empty() {
            let _ = self.fs.remove_file(&self.part);
        }
        if !self.staging.as_os_str().is_empty() {
            let _ = self.fs.remove_dir_all(&self.staging);
        }
    }
}

fn commit_store(host: &Host<'_>, from: &Path, to: &Path) -> Result<()> {
    if let Some(parent) = to.parent() {
        host.fs
            .create_dir_all(parent)
            .map_err(|err| Error::from_io("pypi.store_commit", err))?;
    }
    if host.fs.metadata(to).is_ok() {
        let trash_name = format!(
            ".trash-{}-{}",
            to.file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("wheel"),
            xqua_os::random_16_hex()
                .map_err(|err| { Error::operational("pypi.staging", err.to_string()) })?
        );
        let trash = to.with_file_name(trash_name);
        host.fs
            .rename(to, &trash)
            .map_err(|err| Error::from_io("pypi.store_commit", err))?;
        if let Err(err) = host.fs.rename(from, to) {
            let _ = host.fs.rename(&trash, to);
            return Err(Error::from_io("pypi.store_commit", err));
        }
        let _ = host.fs.remove_dir_all(&trash);
    } else if let Err(err) = host.fs.rename(from, to) {
        return Err(Error::from_io("pypi.store_commit", err));
    }
    if let Some(parent) = to.parent() {
        host.fs
            .sync_dir(parent)
            .map_err(|err| Error::from_io("pypi.store_commit", err))?;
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
    headers: &[(String, String)],
    cap: u64,
    too_large_code: &str,
) -> Attempt<Vec<u8>> {
    let response = match transport::attempt(transport, url, headers, net.request_timeout) {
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

fn download_wheel(
    env: &FetchEnv<'_, '_>,
    url: &RegistryUrl,
    part: &Path,
    integrity: &PypiIntegrity,
) -> Result<Vec<u8>> {
    let bytes = with_retries(env.host, env.net, || {
        match fetch_attempt(
            env.net,
            env.transport,
            url,
            &[],
            zip::MAX_WHEEL_BYTES,
            "pypi.zip_too_large",
        ) {
            Attempt::Ok(bytes) => {
                let digest = Sha256::digest(&bytes);
                if digest.as_slice() != integrity.sha256() {
                    Attempt::Fail(Error::operational(
                        "pypi.checksum_mismatch",
                        format!("{url}: downloaded wheel failed pinned SHA-256 check"),
                    ))
                } else {
                    Attempt::Ok(bytes)
                }
            }
            other => other,
        }
    })?;
    write_part(env.host, part, &bytes)?;
    Ok(bytes)
}

fn write_part(host: &Host<'_>, part: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = part.parent() {
        host.fs
            .create_dir_all(parent)
            .map_err(|err| Error::from_io("pypi.staging", err))?;
    }
    let mut writer = host
        .fs
        .create_writer(part, FileMode::Private)
        .map_err(|err| Error::from_io("pypi.staging", err))?;
    writer
        .write_all(bytes)
        .map_err(|err| Error::from_io("pypi.staging", err))?;
    drop(writer);
    host.fs
        .sync_file(part)
        .map_err(|err| Error::from_io("pypi.staging", err))?;
    Ok(())
}

fn check_pypi_url(raw: &str, allowed_hosts: &[String]) -> Result<RegistryUrl> {
    let url = RegistryUrl::parse(raw)?;
    if !host_allowed(url.host(), allowed_hosts) {
        return Err(Error::operational(
            "pypi.host_disallowed",
            format!("{} is not an allowed PyPI host", url.host()),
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

#[cfg(test)]
mod tests {
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use xqua_eco_python::parse_pypi_integrity;
    use xqua_home::MapEnv;
    use xqua_os::Host;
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

    fn integrity_of(bytes: &[u8]) -> PypiIntegrity {
        let digest = Sha256::digest(bytes);
        parse_pypi_integrity(&format!("sha256:{}", hex::encode(digest))).expect("sha")
    }

    fn request(url: Option<String>, integrity: PypiIntegrity) -> PypiWheelRequest {
        PypiWheelRequest {
            name: "Demo".to_string(),
            version: "1.0.0".to_string(),
            filename: "demo-1.0.0-py3-none-any.whl".to_string(),
            url,
            integrity,
        }
    }

    #[test]
    fn lock_stem_and_store_shape() {
        let (home, _host) = test_home("pypi-lock-shape");
        let stem = pypi_lock_file_stem("demo", "1.0.0", "demo-1.0.0-py3-none-any.whl");
        assert_eq!(stem.len(), 32);
        let lock = pypi_pkg_lock(&home, "demo", "1.0.0", "demo-1.0.0-py3-none-any.whl");
        assert!(
            lock.ends_with(format!("registry/locks/crate/pypi-{stem}.lock")),
            "{}",
            lock.display()
        );
        let store = pypi_store_dir(&home, "demo", "1.0.0", &"ab".repeat(32));
        assert!(store.ends_with(format!("store/pypi/demo/1.0.0/{}", "ab".repeat(32))));
    }

    #[test]
    fn http_wheel_commits_store_and_offline_hits() {
        let (home, host) = test_home("pypi-fetch-e2e");
        let wheel = sample_wheel(false);
        let pinned = integrity_of(&wheel);
        let server = RegistryServer::start(vec![RegistryEntry::new(
            "/packages/demo-1.0.0-py3-none-any.whl",
            wheel.clone(),
        )])
        .expect("srv");
        let url = format!("{}packages/demo-1.0.0-py3-none-any.whl", server.url());
        let opts = PypiFetchOptions::default();
        let report = fetch_pypi(&host, &home, &[request(Some(url), pinned)], &opts).expect("fetch");
        assert_eq!(report.downloaded, 1);
        assert_eq!(report.cached, 0);
        let got = &report.wheels[0];
        assert!(!got.cached);
        assert_eq!(
            got.store_path,
            pypi_store_dir(&home, "demo", "1.0.0", &got.record.pkg_key)
        );
        assert_eq!(
            host.fs
                .read(&got.store_path.join("demo/__init__.py"))
                .expect("init"),
            b"x = 1\n"
        );
        assert!(pypi_record_path(&home, &got.record.pkg_key).is_file());
        assert!(
            !host
                .fs
                .read_dir(&home.cas_tmp())
                .unwrap_or_default()
                .iter()
                .any(|entry| entry.name.starts_with("pypi-"))
        );

        server.clear();
        let offline = PypiFetchOptions {
            offline: true,
            ..PypiFetchOptions::default()
        };
        let second = fetch_pypi(
            &host,
            &home,
            &[request(
                Some(format!("{}packages/x.whl", server.url())),
                pinned,
            )],
            &offline,
        )
        .expect("offline hit");
        assert_eq!(second.downloaded, 0);
        assert_eq!(second.cached, 1);
        assert!(second.wheels[0].cached);
        assert!(server.requests().is_empty());
    }

    #[test]
    fn checksum_mismatch_and_offline_miss_leave_store_empty() {
        let (home, host) = test_home("pypi-fetch-miss");
        let good = sample_wheel(false);
        let bad = sample_wheel(true);
        let pinned = integrity_of(&good);
        let server = RegistryServer::start(vec![RegistryEntry::new(
            "/packages/demo-1.0.0-py3-none-any.whl",
            bad,
        )])
        .expect("srv");
        let url = format!("{}packages/demo-1.0.0-py3-none-any.whl", server.url());
        let offline = PypiFetchOptions {
            offline: true,
            ..PypiFetchOptions::default()
        };
        let miss = fetch_pypi(
            &host,
            &home,
            &[request(Some(url.clone()), pinned)],
            &offline,
        )
        .expect_err("offline miss");
        assert_eq!(miss.code, "registry.offline_miss");

        let err = fetch_pypi(
            &host,
            &home,
            &[request(Some(url), pinned)],
            &PypiFetchOptions::default(),
        )
        .expect_err("checksum");
        assert_eq!(err.code, "pypi.checksum_mismatch");
        assert!(!home.path("store/pypi").join("demo").exists());
        assert!(
            !home.path("registry/pypi").join("records").exists()
                || host
                    .fs
                    .read_dir(&home.path("registry/pypi").join("records"))
                    .map(|entries| entries.is_empty())
                    .unwrap_or(true)
        );
    }

    #[test]
    fn record_mismatch_does_not_commit() {
        let (home, host) = test_home("pypi-fetch-record");
        let wheel = sample_wheel(true);
        let pinned = integrity_of(&wheel);
        let server = RegistryServer::start(vec![RegistryEntry::new("/packages/demo.whl", wheel)])
            .expect("srv");
        let url = format!("{}packages/demo.whl", server.url());
        let mut req = request(Some(url), pinned);
        req.filename = "demo.whl".to_string();
        let err =
            fetch_pypi(&host, &home, &[req], &PypiFetchOptions::default()).expect_err("record");
        assert_eq!(err.code, "py.record_mismatch");
        assert!(!home.path("store/pypi").join("demo").exists());
    }

    #[test]
    fn simple_json_resolves_then_fetches_the_wheel() {
        let (home, host) = test_home("pypi-fetch-simple");
        let wheel = sample_wheel(false);
        let pinned = integrity_of(&wheel);
        let server = RegistryServer::start(vec![]).expect("srv");
        let file_url = format!("{}packages/demo-1.0.0-py3-none-any.whl", server.url());
        let index = json!({
            "name": "demo",
            "files": [{
                "filename": "demo-1.0.0-py3-none-any.whl",
                "url": file_url,
                "hashes": {"sha256": hex::encode(pinned.sha256())}
            }]
        });
        server.set_entry(RegistryEntry::new(
            "/simple/demo/",
            serde_json::to_vec(&index).expect("json"),
        ));
        server.set_entry(RegistryEntry::new(
            "/packages/demo-1.0.0-py3-none-any.whl",
            wheel,
        ));
        let opts = PypiFetchOptions {
            simple_url: Some(format!("{}simple/", server.url())),
            ..PypiFetchOptions::default()
        };
        let report = fetch_pypi(&host, &home, &[request(None, pinned)], &opts).expect("simple");
        assert_eq!(report.downloaded, 1);
        assert_eq!(
            host.fs
                .read(&report.wheels[0].store_path.join("demo/__init__.py"))
                .expect("init"),
            b"x = 1\n"
        );
        assert!(server.count("/simple/demo/") >= 1);
        assert!(server.count("/packages/demo-1.0.0-py3-none-any.whl") >= 1);
    }

    #[test]
    fn simple_html_and_index_sha_mismatch() {
        let project = RegistryUrl::parse("http://127.0.0.1:9/simple/demo/").expect("url");
        let integrity = parse_pypi_integrity(&format!("sha256:{}", "ab".repeat(32))).expect("sha");
        let html = r#"<a href="/packages/demo-1.0.0-py3-none-any.whl#sha256=ab">demo</a>"#;
        let url = select_simple_file(
            html.as_bytes(),
            &project,
            "demo-1.0.0-py3-none-any.whl",
            &integrity,
        )
        .expect("html");
        assert_eq!(
            url,
            "http://127.0.0.1:9/packages/demo-1.0.0-py3-none-any.whl"
        );
        let body = json!({
            "files": [{
                "filename": "demo-1.0.0-py3-none-any.whl",
                "url": "https://files.pythonhosted.org/packages/demo.whl",
                "hashes": {"sha256": "cd".repeat(32)}
            }]
        });
        let err = select_simple_file(
            &serde_json::to_vec(&body).expect("json"),
            &project,
            "demo-1.0.0-py3-none-any.whl",
            &integrity,
        )
        .expect_err("index sha");
        assert_eq!(err.code, "pypi.checksum_mismatch");
    }

    #[test]
    fn disallowed_host_fails_before_download() {
        let (home, host) = test_home("pypi-fetch-host");
        let integrity = parse_pypi_integrity(&format!("sha256:{}", "11".repeat(32))).expect("sha");
        let err = fetch_pypi(
            &host,
            &home,
            &[request(
                Some("https://evil.example/demo-1.0.0-py3-none-any.whl".to_string()),
                integrity,
            )],
            &PypiFetchOptions::default(),
        )
        .expect_err("host");
        assert_eq!(err.code, "pypi.host_disallowed");
    }

    #[test]
    fn retain_root_lists_cas_tree_and_no_retain_omits_it() {
        let wheel = sample_wheel(false);
        let pinned = integrity_of(&wheel);
        let server = RegistryServer::start(vec![RegistryEntry::new(
            "/packages/demo-1.0.0-py3-none-any.whl",
            wheel,
        )])
        .expect("srv");
        let url = format!("{}packages/demo-1.0.0-py3-none-any.whl", server.url());
        let req = request(Some(url), pinned);

        let (home, host) = test_home("pypi-fetch-retain");
        let report = fetch_pypi(
            &host,
            &home,
            std::slice::from_ref(&req),
            &PypiFetchOptions::default(),
        )
        .expect("retain");
        let root_id =
            xqua_eco_python::py_lock_root_id("pypi", &[report.wheels[0].record.pkg_key.as_str()]);
        let root = home
            .path("state/roots")
            .join(format!("fetch-pypi-{root_id}"));
        assert!(root.is_file(), "{}", root.display());
        assert_cas_trees(&host, &home, &root);

        let (home, host) = test_home("pypi-fetch-no-retain");
        let opts = PypiFetchOptions {
            retain: false,
            ..PypiFetchOptions::default()
        };
        fetch_pypi(&host, &home, std::slice::from_ref(&req), &opts).expect("no retain");
        assert!(roots_with_prefix(&home, "fetch-pypi-").is_empty());
        assert!(cas_tree_files(&home) > 0);

        let (home, host) = test_home("pypi-fetch-scope");
        let _scope = pypi_retain_scope(false);
        fetch_pypi(&host, &home, &[req], &PypiFetchOptions::default()).expect("scope");
        assert!(roots_with_prefix(&home, "fetch-pypi-").is_empty());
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

    fn sample_wheel(bad_record: bool) -> Vec<u8> {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        let init = b"x = 1\n";
        let meta = b"Name: demo\n";
        let record = if bad_record {
            "demo/__init__.py,sha256=AAAA,6\ndemo-1.0.0.dist-info/METADATA,sha256=AAAA,11\ndemo-1.0.0.dist-info/RECORD,,\n".to_string()
        } else {
            format!(
                "{},sha256={},{}\n{},sha256={},{}\ndemo-1.0.0.dist-info/RECORD,,\n",
                "demo/__init__.py",
                urlsafe_b64(&sha256_bytes(init)),
                init.len(),
                "demo-1.0.0.dist-info/METADATA",
                urlsafe_b64(&sha256_bytes(meta)),
                meta.len(),
            )
        };
        build_stored_zip(&[
            ("demo/__init__.py", init),
            ("demo-1.0.0.dist-info/METADATA", meta),
            ("demo-1.0.0.dist-info/RECORD", record.as_bytes()),
        ])
    }

    fn sha256_bytes(data: &[u8]) -> [u8; 32] {
        let digest = Sha256::digest(data);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    fn urlsafe_b64(data: &[u8]) -> String {
        const ALPH: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        let mut index = 0usize;
        while index + 3 <= data.len() {
            let assembled = (u32::from(data[index]) << 16)
                | (u32::from(data[index + 1]) << 8)
                | u32::from(data[index + 2]);
            out.push(ALPH[((assembled >> 18) & 63) as usize] as char);
            out.push(ALPH[((assembled >> 12) & 63) as usize] as char);
            out.push(ALPH[((assembled >> 6) & 63) as usize] as char);
            out.push(ALPH[(assembled & 63) as usize] as char);
            index += 3;
        }
        let rest = data.len() - index;
        if rest == 1 {
            let assembled = u32::from(data[index]) << 16;
            out.push(ALPH[((assembled >> 18) & 63) as usize] as char);
            out.push(ALPH[((assembled >> 12) & 63) as usize] as char);
        } else if rest == 2 {
            let assembled = (u32::from(data[index]) << 16) | (u32::from(data[index + 1]) << 8);
            out.push(ALPH[((assembled >> 18) & 63) as usize] as char);
            out.push(ALPH[((assembled >> 12) & 63) as usize] as char);
            out.push(ALPH[((assembled >> 6) & 63) as usize] as char);
        }
        out
    }

    fn crc32_ieee(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                if crc & 1 != 0 {
                    crc = (crc >> 1) ^ 0xEDB8_8320;
                } else {
                    crc >>= 1;
                }
            }
        }
        !crc
    }

    fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut local = Vec::new();
        let mut central = Vec::new();
        for (name, data) in entries {
            let offset = u32::try_from(local.len()).expect("offset");
            let crc = crc32_ieee(data);
            push_u32(&mut local, 0x0403_4b50);
            push_u16(&mut local, 20);
            push_u16(&mut local, 0);
            push_u16(&mut local, 0);
            push_u16(&mut local, 0);
            push_u16(&mut local, 0);
            push_u32(&mut local, crc);
            push_u32(&mut local, data.len() as u32);
            push_u32(&mut local, data.len() as u32);
            push_u16(&mut local, name.len() as u16);
            push_u16(&mut local, 0);
            local.extend_from_slice(name.as_bytes());
            local.extend_from_slice(data);

            push_u32(&mut central, 0x0201_4b50);
            push_u16(&mut central, 20);
            push_u16(&mut central, 20);
            push_u16(&mut central, 0);
            push_u16(&mut central, 0);
            push_u16(&mut central, 0);
            push_u16(&mut central, 0);
            push_u32(&mut central, crc);
            push_u32(&mut central, data.len() as u32);
            push_u32(&mut central, data.len() as u32);
            push_u16(&mut central, name.len() as u16);
            push_u16(&mut central, 0);
            push_u16(&mut central, 0);
            push_u16(&mut central, 0);
            push_u16(&mut central, 0);
            push_u32(&mut central, 0);
            push_u32(&mut central, offset);
            central.extend_from_slice(name.as_bytes());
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

    fn push_u16(buf: &mut Vec<u8>, value: u16) {
        buf.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u32(buf: &mut Vec<u8>, value: u32) {
        buf.extend_from_slice(&value.to_le_bytes());
    }
}
