//! Sparse registry index reader implementing `xqua_eco_rust::resolve::IndexSource`.
//!
//! Fetches `config.json` and `<prefix>/<crate>` index files strictly through
//! `xqua-fetch`'s validated `RegistryUrl`, `CacheStore`, `NetworkConfig`,
//! `Transport`, and rank-24 index locks (`registry/locks/index/*`).

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use serde::Deserialize;
use xqua_eco_rust::{
    LockSource,
    build_manifest::{BuildDep, FeatureValue, parse_feature_value},
    manifest::DepKind,
    resolve::{
        IndexCrateVersion, IndexDep, IndexSource, ResolveOutcome, ResolveRequest, UpdateSpec,
        parse_msrv, resolve,
    },
};
use xqua_home::Home;
use xqua_os::{Error, Host, LockMode, Result, lock_with};

use crate::{
    cache::{CacheStore, sanitize_host},
    index,
    registry_url::{RegistryUrl, is_loopback},
    transport::{self, NetworkConfig, Transport, UreqTransport},
};

const DEFAULT_REGISTRY: &str = "https://index.crates.io/";
const CRATES_IO_LOCK_URL: &str = "https://github.com/rust-lang/crates.io-index";
const CONFIG_CAP: u64 = 1024 * 1024;

/// Options controlling sparse index resolution.
#[derive(Clone, Debug, Default)]
pub struct IndexResolveOptions {
    /// `--registry` override (`index.crates.io` or loopback URL).
    pub registry: Option<String>,
    /// `--offline`: serve from cache only, fail with `registry.offline_miss` on miss.
    pub offline: bool,
    /// `--refresh`: bypass index/config TTL and revalidate via conditional GET.
    pub refresh: bool,
    /// `--jobs`: bounded parallel index prefetch workers (clamped to `1..=8`).
    pub jobs: Option<u32>,
}

/// Sparse index reader backed by `CacheStore` and `Transport`.
pub struct SparseIndexClient<'a> {
    host: &'a Host<'a>,
    home: &'a Home,
    net: NetworkConfig,
    transport: Arc<dyn Transport>,
    base: RegistryUrl,
    host_name: String,
    cache: CacheStore<'a>,
    refresh: bool,
    jobs: u32,
    lock_source: LockSource,
    config_checked: bool,
    loaded: BTreeMap<String, Vec<IndexCrateVersion>>,
    req_cache: BTreeMap<String, BuildDep>,
}

impl<'a> SparseIndexClient<'a> {
    /// Construct a client using the production `UreqTransport`.
    pub fn new(host: &'a Host<'a>, home: &'a Home, options: &IndexResolveOptions) -> Result<Self> {
        Self::build(host, home, options, None)
    }

    /// Construct a client over an injected `Transport` (for unit tests and fault injection).
    pub fn with_transport(
        host: &'a Host<'a>,
        home: &'a Home,
        options: &IndexResolveOptions,
        transport: Arc<dyn Transport>,
    ) -> Result<Self> {
        Self::build(host, home, options, Some(transport))
    }

    fn build(
        host: &'a Host<'a>,
        home: &'a Home,
        options: &IndexResolveOptions,
        transport: Option<Arc<dyn Transport>>,
    ) -> Result<Self> {
        let config = home.config(host)?;
        let mut net = NetworkConfig::from_config(&config);
        if options.offline {
            net.offline = true;
        }
        let jobs = options.jobs.unwrap_or(config.jobs_cpu).clamp(1, 8);
        let transport = transport.unwrap_or_else(|| Arc::new(UreqTransport::new(&net)));
        let registry_text = options.registry.as_deref().unwrap_or(DEFAULT_REGISTRY);
        let base = RegistryUrl::parse(registry_text)?;
        let host_name = base.host().to_string();
        if host_name != "index.crates.io" && !is_loopback(&host_name) {
            return Err(Error::operational(
                "registry.host_refused",
                format!("{registry_text}: the registry host is not allowed"),
            ));
        }
        let lock_source = if host_name == "index.crates.io" {
            LockSource::registry(CRATES_IO_LOCK_URL)
        } else {
            LockSource::sparse(base.to_string())
        };
        let cache = CacheStore::new(home, host, &host_name);
        Ok(Self {
            host,
            home,
            net,
            transport,
            base,
            host_name,
            cache,
            refresh: options.refresh,
            jobs,
            lock_source,
            config_checked: false,
            loaded: BTreeMap::new(),
            req_cache: BTreeMap::new(),
        })
    }

    fn needs_network(&self, body_path: &Path) -> bool {
        if self.net.offline {
            return false;
        }
        if self.refresh {
            return true;
        }
        let now = self.host.clock.wall_ms();
        !matches!(
            self.cache.read(body_path),
            Some((_, meta)) if self.cache.fresh(&meta, self.net.index_ttl_secs, now)
        )
    }

    fn ensure_config_checked(&mut self) -> Result<()> {
        if self.config_checked || self.net.offline {
            return Ok(());
        }
        let config_url = self.base.join("config.json")?;
        let body = get_resource(
            self.home,
            self.host,
            &self.net,
            &self.transport,
            &self.cache,
            &self.cache.config_path(),
            &config_url,
            self.net.config_ttl_secs,
            self.refresh,
            CONFIG_CAP,
            false,
            &index_lock_name(&self.host_name, None),
        )?;
        let _ = index::download_base(&body)?;
        self.config_checked = true;
        Ok(())
    }

    fn fetch_crate_versions(
        &self,
        crate_name: &str,
        req_cache: &mut BTreeMap<String, BuildDep>,
    ) -> Result<Vec<IndexCrateVersion>> {
        let rel_path = index::index_path(crate_name);
        let body_path = self.cache.index_path(&rel_path);
        let url = self.base.join(&rel_path)?;
        let body = get_resource(
            self.home,
            self.host,
            &self.net,
            &self.transport,
            &self.cache,
            &body_path,
            &url,
            self.net.index_ttl_secs,
            self.refresh,
            self.net.max_index_bytes,
            true,
            &index_lock_name(&self.host_name, Some(crate_name)),
        )?;
        parse_index_body(&body, crate_name, req_cache)
    }
}

impl IndexSource for SparseIndexClient<'_> {
    fn lock_source(&self) -> LockSource {
        self.lock_source.clone()
    }

    fn versions(&mut self, crate_name: &str) -> Result<&[IndexCrateVersion]> {
        if !self.loaded.contains_key(crate_name) {
            validate_crate_name(crate_name)?;
            let rel_path = index::index_path(crate_name);
            let body_path = self.cache.index_path(&rel_path);
            if !self.config_checked && self.needs_network(&body_path) {
                self.ensure_config_checked()?;
            }
            let mut req_cache = std::mem::take(&mut self.req_cache);
            let parsed = self.fetch_crate_versions(crate_name, &mut req_cache);
            self.req_cache = req_cache;
            self.loaded.insert(crate_name.to_string(), parsed?);
        }
        Ok(self.loaded[crate_name].as_slice())
    }

    fn prefetch(&mut self, crate_names: &[String]) -> Result<()> {
        let missing: Vec<String> = crate_names
            .iter()
            .filter(|name| !self.loaded.contains_key(name.as_str()))
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        for name in &missing {
            validate_crate_name(name)?;
        }
        if !self.net.offline
            && !self.config_checked
            && missing
                .iter()
                .any(|name| self.needs_network(&self.cache.index_path(&index::index_path(name))))
        {
            self.ensure_config_checked()?;
        }

        if missing.len() == 1 || self.jobs <= 1 {
            let mut req_cache = std::mem::take(&mut self.req_cache);
            let res: Result<_> = (|| {
                let mut out = Vec::with_capacity(missing.len());
                for name in &missing {
                    let versions = self.fetch_crate_versions(name, &mut req_cache)?;
                    out.push((name.clone(), versions));
                }
                Ok(out)
            })();
            self.req_cache = req_cache;
            for (name, versions) in res? {
                self.loaded.insert(name, versions);
            }
            return Ok(());
        }

        type FetchedBatch = Vec<(String, Vec<IndexCrateVersion>)>;
        let workers = missing.len().min(self.jobs as usize);
        let next = AtomicUsize::new(0);
        let stop = AtomicBool::new(false);
        let parts: Vec<Result<FetchedBatch>> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                handles.push(scope.spawn(|| {
                    let mut local_req_cache = BTreeMap::new();
                    let mut local_out = Vec::new();
                    loop {
                        if stop.load(Ordering::SeqCst) {
                            break;
                        }
                        let idx = next.fetch_add(1, Ordering::SeqCst);
                        let Some(name) = missing.get(idx) else {
                            break;
                        };
                        match self.fetch_crate_versions(name, &mut local_req_cache) {
                            Ok(versions) => local_out.push((name.clone(), versions)),
                            Err(err) => {
                                stop.store(true, Ordering::SeqCst);
                                return Err(err);
                            }
                        }
                    }
                    Ok(local_out)
                }));
            }
            handles
                .into_iter()
                .map(|handle| {
                    handle.join().unwrap_or_else(|_| {
                        Err(Error::invariant(
                            "registry.prefetch_worker",
                            "index prefetch worker panicked",
                        ))
                    })
                })
                .collect()
        });

        let mut fetched = BTreeMap::new();
        for part in parts {
            for (name, versions) in part? {
                fetched.insert(name, versions);
            }
        }
        for (name, versions) in fetched {
            self.loaded.insert(name, versions);
        }
        Ok(())
    }
}

/// Resolve a `Cargo.lock` model against the sparse index using an injected `Transport`.
pub fn resolve_lock_with_transport(
    host: &Host<'_>,
    home: &Home,
    request: &ResolveRequest<'_>,
    options: &IndexResolveOptions,
    transport: Arc<dyn Transport>,
) -> Result<ResolveOutcome> {
    let mut client = SparseIndexClient::with_transport(host, home, options, transport)?;
    resolve(request, &mut client)
}

/// Resolve a `Cargo.lock` model against the sparse index using the production `UreqTransport`.
pub fn resolve_lock(
    host: &Host<'_>,
    home: &Home,
    request: &ResolveRequest<'_>,
    options: &IndexResolveOptions,
) -> Result<ResolveOutcome> {
    let mut client = SparseIndexClient::new(host, home, options)?;
    resolve(request, &mut client)
}

#[derive(Deserialize)]
struct RawIndexLine {
    name: String,
    vers: String,
    #[serde(default)]
    deps: Option<Vec<RawIndexDep>>,
    cksum: String,
    #[serde(default)]
    features: Option<BTreeMap<String, Vec<String>>>,
    #[serde(default)]
    features2: Option<BTreeMap<String, Vec<String>>>,
    #[serde(default)]
    yanked: Option<bool>,
    #[serde(default)]
    links: Option<String>,
    #[serde(default)]
    rust_version: Option<String>,
}

#[derive(Deserialize)]
struct RawIndexDep {
    name: String,
    req: String,
    #[serde(default)]
    package: Option<String>,
    #[serde(default)]
    features: Option<Vec<String>>,
    #[serde(default)]
    optional: Option<bool>,
    #[serde(default)]
    default_features: Option<bool>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    registry: Option<String>,
}

fn parse_index_body(
    body: &[u8],
    crate_name: &str,
    req_cache: &mut BTreeMap<String, BuildDep>,
) -> Result<Vec<IndexCrateVersion>> {
    let text = std::str::from_utf8(body)
        .map_err(|_| Error::operational("registry.malformed", "the index body is not UTF-8"))?;
    let mut versions = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let value: serde_json::Value = serde_json::from_str(line)
            .map_err(|e| Error::operational("registry.malformed", e.to_string()))?;
        if let Some(v_val) = value.get("v")
            && !v_val.is_null()
        {
            let v = v_val.as_i64().ok_or_else(|| {
                Error::operational("registry.malformed", "index line field v is not an integer")
            })?;
            if v < 1 {
                return Err(Error::operational(
                    "registry.malformed",
                    "an index line has v below 1",
                ));
            }
            if v > 2 {
                continue;
            }
        }
        let raw: RawIndexLine = serde_json::from_value(value)
            .map_err(|e| Error::operational("registry.malformed", e.to_string()))?;
        if raw.name != crate_name {
            return Err(Error::operational(
                "registry.malformed",
                format!("index line names {}, not {crate_name}", raw.name),
            ));
        }
        if raw.vers.is_empty() || raw.vers.trim() != raw.vers {
            return Err(Error::operational(
                "registry.malformed",
                format!("invalid version {:?} in index for {crate_name}", raw.vers),
            ));
        }
        let vers = UpdateSpec::parse(&format!("a@{}", raw.vers))
            .map_err(|_| {
                Error::operational(
                    "registry.malformed",
                    format!("invalid semver {:?} in index for {crate_name}", raw.vers),
                )
            })?
            .version
            .ok_or_else(|| {
                Error::operational(
                    "registry.malformed",
                    format!("missing semver {:?} in index for {crate_name}", raw.vers),
                )
            })?;
        if !xqua_cas::hash::is_hex64(&raw.cksum) {
            return Err(Error::operational(
                "registry.malformed",
                "an index cksum is not 64 lowercase hex",
            ));
        }
        let rust_version = match raw.rust_version.as_deref() {
            None => None,
            Some(s) => Some(parse_msrv(s).ok_or_else(|| {
                Error::operational(
                    "registry.malformed",
                    format!("invalid rust_version {s:?} in index for {crate_name}"),
                )
            })?),
        };

        let mut deps = Vec::new();
        for dep in raw.deps.unwrap_or_default() {
            let kind = match dep.kind.as_deref() {
                None | Some("normal") => DepKind::Normal,
                Some("dev") => DepKind::Dev,
                Some("build") => DepKind::Build,
                Some(other) => {
                    return Err(Error::operational(
                        "registry.malformed",
                        format!("unknown dependency kind {other:?} in index for {crate_name}"),
                    ));
                }
            };
            let req = cache_version_req(&dep.req, req_cache)?
                .version_req
                .clone()
                .expect("non-null version_req");
            let package = dep
                .package
                .filter(|p| !p.is_empty())
                .unwrap_or_else(|| dep.name.clone());
            deps.push(IndexDep {
                name: dep.name,
                package,
                req,
                features: dep.features.unwrap_or_default(),
                optional: dep.optional.unwrap_or(false),
                default_features: dep.default_features.unwrap_or(true),
                target: dep.target.filter(|t| !t.is_empty()),
                kind,
                registry: dep.registry.filter(|r| !r.is_empty()),
            });
        }

        let mut features: BTreeMap<String, Vec<FeatureValue>> = BTreeMap::new();
        if let Some(f1) = raw.features {
            for (k, vals) in f1 {
                features.insert(k, vals.iter().map(|s| parse_feature_value(s)).collect());
            }
        }
        if let Some(f2) = raw.features2 {
            for (k, vals) in f2 {
                let entry = features.entry(k).or_default();
                for s in vals {
                    let parsed = parse_feature_value(&s);
                    if !entry.contains(&parsed) {
                        entry.push(parsed);
                    }
                }
            }
        }
        let named_deps: BTreeSet<String> = features
            .values()
            .flatten()
            .filter_map(|v| match v {
                FeatureValue::Dep(d) => Some(d.clone()),
                _ => None,
            })
            .collect();
        for dep in &deps {
            if dep.optional
                && dep.kind != DepKind::Dev
                && !named_deps.contains(&dep.name)
                && !features.contains_key(&dep.name)
            {
                features.insert(dep.name.clone(), vec![FeatureValue::Dep(dep.name.clone())]);
            }
        }

        versions.push(IndexCrateVersion {
            name: raw.name,
            vers,
            deps,
            cksum: raw.cksum,
            features,
            yanked: raw.yanked.unwrap_or(false),
            links: raw.links.filter(|l| !l.is_empty()),
            rust_version,
        });
    }
    versions.sort_by(|a, b| b.vers.cmp(&a.vers));
    Ok(versions)
}

/// Parse a `semver::VersionReq` via `xqua_eco_rust::build_manifest::BuildDep`
/// deserialization without adding a direct `semver` edge to `xqua-fetch`.
fn cache_version_req<'b>(
    raw: &str,
    cache: &'b mut BTreeMap<String, BuildDep>,
) -> Result<&'b BuildDep> {
    if !cache.contains_key(raw) {
        let parsed: BuildDep = serde_json::from_value(serde_json::json!({
            "name": "",
            "package": "",
            "kind": "Normal",
            "platform": null,
            "optional": false,
            "default_features": true,
            "features": [],
            "version_req": raw,
            "path": null,
        }))
        .map_err(|e| {
            Error::operational(
                "registry.malformed",
                format!("invalid version requirement {raw:?}: {e}"),
            )
        })?;
        cache.insert(raw.to_string(), parsed);
    }
    Ok(&cache[raw])
}

fn validate_crate_name(name: &str) -> Result<()> {
    let valid = !name.is_empty()
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    if !valid {
        return Err(Error::operational(
            "registry.malformed",
            format!("{name}: unsafe crate name for sparse index lookup"),
        ));
    }
    Ok(())
}

fn index_lock_name(host_name: &str, crate_name: Option<&str>) -> String {
    match crate_name {
        Some(name) => format!(
            "{}@{}.lock",
            sanitize_host(host_name),
            name.to_ascii_lowercase()
        ),
        None => format!("{}.lock", sanitize_host(host_name)),
    }
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

#[allow(clippy::too_many_arguments)]
fn get_resource(
    home: &Home,
    host: &Host<'_>,
    net: &NetworkConfig,
    transport: &Arc<dyn Transport>,
    cache: &CacheStore<'_>,
    body_path: &Path,
    url: &RegistryUrl,
    ttl_secs: u64,
    refresh: bool,
    cap: u64,
    index_resource: bool,
    lock_name: &str,
) -> Result<Vec<u8>> {
    let now = host.clock.wall_ms();
    if let Some((body, meta)) = cache.read(body_path)
        && !refresh
        && cache.fresh(&meta, ttl_secs, now)
    {
        return Ok(body);
    }
    if net.offline {
        return match cache.read(body_path) {
            Some((body, _)) => Ok(body),
            None => Err(Error::operational(
                "registry.offline_miss",
                format!("{url} is not in the cache"),
            )),
        };
    }
    // Rank 24: one fetch and cache write per index file (or `config.json`).
    let lock_path = home.path("registry/locks/index").join(lock_name);
    let _lock = lock_with(
        host.fs,
        &lock_path,
        LockMode::Exclusive,
        home.renew_lock_deadline(host.clock.mono_ns())
            .lock_deadline_ns(),
        host.clock,
    )?;
    let cached = cache.read(body_path);
    if let Some((body, meta)) = &cached
        && !refresh
        && cache.fresh(meta, ttl_secs, now)
    {
        return Ok(body.clone());
    }
    let mut headers = Vec::new();
    if let Some((_, meta)) = &cached {
        if let Some(etag) = &meta.etag {
            headers.push(("If-None-Match".to_string(), etag.clone()));
        } else if let Some(modified) = &meta.last_modified {
            headers.push(("If-Modified-Since".to_string(), modified.clone()));
        }
    }
    let (status, response_headers, body) =
        transport::get_bytes(transport, url, &headers, net, cap)?;
    match status {
        304 => {
            let Some((cached_body, meta)) = cached else {
                return Err(Error::invariant(
                    "registry.malformed",
                    format!("{url} returned 304 with no cached body"),
                ));
            };
            cache.touch(body_path, meta, now)?;
            Ok(cached_body)
        }
        200 => {
            let etag = header(&response_headers, "etag").map(str::to_string);
            let last_modified = header(&response_headers, "last-modified").map(str::to_string);
            cache.store(body_path, &body, etag, last_modified, status, now)?;
            Ok(body)
        }
        404 | 410 | 451 if index_resource => Err(Error::operational(
            "registry.index_missing",
            format!("{url} returned {status}"),
        )),
        404 | 410 | 451 => Err(Error::operational(
            "registry.http",
            format!("{url} returned {status}"),
        )),
        300..=399 => Err(Error::operational(
            "registry.redirect_refused",
            format!("{url} returned {status}"),
        )),
        _ => Err(Error::operational(
            "registry.http",
            format!("{url} returned {status}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, io::Cursor, sync::Mutex};

    use xqua_eco_rust::{
        build_manifest::{BuildManifest, RootInfo, parse_build_manifest_with_root, parse_root},
        manifest::{Workspace, load_workspace, path_closure_manifests},
    };
    use xqua_home::MapEnv;
    use xqua_test_support::registry::{RegistryEntry, RegistryServer};

    use super::*;
    use crate::transport::HttpResponse;

    fn fixture_home(tag: &str) -> (Home, Host<'static>) {
        let root = xqua_test_support::home(tag);
        let host = Host::real();
        let env = MapEnv::new().with_var("XQUA_HOME", root.to_string_lossy().into_owned());
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure");
        (home, host)
    }

    fn load_ws(
        tag: &str,
        cargo_toml: &str,
    ) -> (std::path::PathBuf, Workspace, RootInfo, Vec<BuildManifest>) {
        let dir = xqua_test_support::scratch(tag);
        std::fs::create_dir_all(dir.join("src")).expect("mkdir src");
        std::fs::write(dir.join("Cargo.toml"), cargo_toml).expect("write Cargo.toml");
        std::fs::write(dir.join("src/lib.rs"), "pub fn lib_fn() {}\n").expect("write lib.rs");
        let host = Host::real();
        let ws = load_workspace(&host, &dir.join("Cargo.toml")).expect("load_workspace");
        let root_info = parse_root(&host, &ws.manifest_path).expect("parse_root");
        let closure = path_closure_manifests(&host, &ws).expect("path_closure_manifests");
        let path_packages = closure
            .into_iter()
            .map(|(_, own_ws_root, m)| {
                parse_build_manifest_with_root(&host, &m.path, Some(&own_ws_root))
                    .expect("parse_build_manifest")
            })
            .collect();
        (dir, ws, root_info, path_packages)
    }

    fn hex64(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn config_json(dl_base: &str) -> Vec<u8> {
        format!(r#"{{"dl":"{dl_base}/crates"}}"#).into_bytes()
    }

    #[test]
    fn test_sparse_index_client_online_offline_and_features2() {
        let server = RegistryServer::start(vec![]).expect("start registry");
        let base_url = server.url();
        let trimmed = base_url.trim_end_matches('/');

        let a_line = serde_json::json!({
            "name": "a",
            "vers": "1.2.0",
            "deps": [
                {
                    "name": "b_alias",
                    "package": "bar",
                    "req": "^0.4",
                    "features": ["feat2"],
                    "optional": true,
                    "default_features": false,
                    "target": null,
                    "kind": "normal",
                    "registry": null
                }
            ],
            "cksum": hex64('a'),
            "features": {
                "default": ["std"],
                "std": []
            },
            "features2": {
                "extra": ["b_alias?/deep"]
            },
            "yanked": false,
            "links": "native-a",
            "rust_version": "1.75",
            "v": 2
        });
        let a_v3 = serde_json::json!({
            "name": "a",
            "vers": "9.9.9",
            "v": 3,
            "future_only": true
        });
        let a_body = format!("{a_line}\n{a_v3}\n");

        let bar_v1 = serde_json::json!({
            "name": "bar",
            "vers": "0.4.2",
            "deps": [],
            "cksum": hex64('b'),
            "features": {
                "feat2": [],
                "deep": []
            },
            "yanked": false,
            "v": 1
        });

        server.set_entry(RegistryEntry::new("/config.json", config_json(trimmed)));
        server.set_entry(RegistryEntry::new("/1/a", a_body.into_bytes()));
        server.set_entry(RegistryEntry::new(
            "/3/b/bar",
            format!("{bar_v1}\n").into_bytes(),
        ));

        let (_dir, ws, root_info, path_packages) = load_ws(
            "idx-online-offline",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\na = { version = \"^1.0\", features = [\"b_alias\", \"extra\"] }\n",
        );
        let (home, host) = fixture_home("idx-online-offline-home");
        let opts = IndexResolveOptions {
            registry: Some(base_url.clone()),
            offline: false,
            refresh: false,
            jobs: Some(2),
        };
        let req = ResolveRequest {
            workspace: &ws,
            root_info: &root_info,
            path_packages,
            existing_lock: None,
            generate_fresh: true,
            update_specs: Vec::new(),
            precise: None,
            msrv_cap: None,
        };

        let outcome = resolve_lock(&host, &home, &req, &opts).expect("online resolve");
        ws.validate_lock_with_registry(&host, &outcome.lock, Some(&base_url))
            .expect("validate_lock_with_registry");
        assert!(outcome.lock.packages.iter().any(|p| p.name == "a"));
        assert!(outcome.lock.packages.iter().any(|p| p.name == "bar"));
        assert_eq!(server.count("/config.json"), 1);
        assert_eq!(server.count("/1/a"), 1);
        assert_eq!(server.count("/3/b/bar"), 1);

        // Fresh cache hit makes zero HTTP requests.
        server.clear();
        let outcome_cached = resolve_lock(&host, &home, &req, &opts).expect("cached resolve");
        assert_eq!(outcome_cached.lock.packages, outcome.lock.packages);
        assert!(
            server.requests().is_empty(),
            "fresh cache hit must not hit network: {:?}",
            server.requests()
        );

        // Offline mode uses cached index files and never touches config.json.
        let cache = CacheStore::new(&home, &host, "127.0.0.1");
        std::fs::remove_file(cache.config_path()).expect("remove cached config.json");
        let offline_opts = IndexResolveOptions {
            registry: Some(base_url.clone()),
            offline: true,
            refresh: false,
            jobs: None,
        };
        let outcome_offline =
            resolve_lock(&host, &home, &req, &offline_opts).expect("offline resolve");
        assert_eq!(outcome_offline.lock.packages, outcome.lock.packages);
        assert!(server.requests().is_empty());

        // Offline miss on uncached crate fails cleanly with registry.offline_miss.
        let mut client = SparseIndexClient::new(&host, &home, &offline_opts).expect("client");
        let err = client.versions("uncached-crate").expect_err("offline miss");
        assert_eq!(err.code, "registry.offline_miss");
    }

    #[test]
    fn test_sparse_index_client_refresh_304_and_auth_required() {
        let server = RegistryServer::start(vec![]).expect("start registry");
        let base_url = server.url();
        let trimmed = base_url.trim_end_matches('/');

        let mut cfg = RegistryEntry::new("/config.json", config_json(trimmed));
        cfg.etag = Some("\"cfg-etag-1\"".to_string());
        let mut foo = RegistryEntry::new(
            "/3/f/foo",
            format!(
                "{}\n",
                serde_json::json!({
                    "name": "foo",
                    "vers": "1.0.0",
                    "deps": [],
                    "cksum": hex64('f'),
                    "features": {},
                    "yanked": false,
                    "v": 1
                })
            )
            .into_bytes(),
        );
        foo.etag = Some("\"foo-etag-1\"".to_string());
        server.set_entry(cfg);
        server.set_entry(foo);

        let (_dir, ws, root_info, path_packages) = load_ws(
            "idx-refresh-304",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\nfoo = \"^1.0\"\n",
        );
        let (home, host) = fixture_home("idx-refresh-304-home");
        let req = ResolveRequest {
            workspace: &ws,
            root_info: &root_info,
            path_packages,
            existing_lock: None,
            generate_fresh: true,
            update_specs: Vec::new(),
            precise: None,
            msrv_cap: None,
        };

        let opts = IndexResolveOptions {
            registry: Some(base_url.clone()),
            offline: false,
            refresh: false,
            jobs: None,
        };
        resolve_lock(&host, &home, &req, &opts).expect("initial fetch");
        server.clear();

        // --refresh sends If-None-Match and reuses cached bodies on 304.
        let refresh_opts = IndexResolveOptions {
            registry: Some(base_url.clone()),
            offline: false,
            refresh: true,
            jobs: None,
        };
        let refreshed = resolve_lock(&host, &home, &req, &refresh_opts).expect("refresh 304");
        assert!(refreshed.lock.packages.iter().any(|p| p.name == "foo"));
        let requests = server.requests();
        assert_eq!(requests.len(), 2);
        assert!(requests.iter().any(
            |r| r.path == "/config.json" && r.header("if-none-match") == Some("\"cfg-etag-1\"")
        ));
        assert!(
            requests.iter().any(
                |r| r.path == "/3/f/foo" && r.header("if-none-match") == Some("\"foo-etag-1\"")
            )
        );

        // auth-required in config.json is refused on online fetch.
        let mut auth_cfg = RegistryEntry::new(
            "/config.json",
            format!(r#"{{"dl":"{trimmed}/crates","auth-required":true}}"#).into_bytes(),
        );
        auth_cfg.etag = Some("\"cfg-etag-2\"".to_string());
        server.set_entry(auth_cfg);
        let err = resolve_lock(&host, &home, &req, &refresh_opts).expect_err("auth required");
        assert_eq!(err.code, "registry.auth_required");
    }

    #[test]
    fn test_sparse_index_client_parallel_prefetch_rank_24_and_validation() {
        let server = RegistryServer::start(vec![]).expect("start registry");
        let base_url = server.url();
        let trimmed = base_url.trim_end_matches('/');
        server.set_entry(RegistryEntry::new("/config.json", config_json(trimmed)));

        let mut names = Vec::new();
        for i in 0..10 {
            let name = format!("crate_{i:02}");
            let rel = index::index_path(&name);
            let v1 = serde_json::json!({
                "name": name,
                "vers": "1.0.0",
                "deps": [],
                "cksum": hex64('1'),
                "features": {},
                "yanked": false,
                "v": 1
            });
            let v2 = serde_json::json!({
                "name": name,
                "vers": "1.2.0",
                "deps": [],
                "cksum": hex64('2'),
                "features": {},
                "yanked": false,
                "v": 1
            });
            let mut entry =
                RegistryEntry::new(format!("/{rel}"), format!("{v1}\n{v2}\n").into_bytes());
            entry.delay_ms = 25;
            entry.concurrent = true;
            server.set_entry(entry);
            names.push(name);
        }

        let (home, host) = fixture_home("idx-prefetch-home");
        let opts = IndexResolveOptions {
            registry: Some(base_url.clone()),
            offline: false,
            refresh: false,
            jobs: Some(4),
        };
        let mut client = SparseIndexClient::new(&host, &home, &opts).expect("client");
        // Include duplicate names to ensure deduplication.
        let mut req_names = names.clone();
        req_names.push(names[0].clone());
        client.prefetch(&req_names).expect("prefetch");

        assert!(
            server.max_concurrent_downloads() >= 2 && server.max_concurrent_downloads() <= 4,
            "expected bounded concurrency in 2..=4, got {}",
            server.max_concurrent_downloads()
        );
        for name in &names {
            let vers = client.versions(name).expect("cached versions");
            assert_eq!(vers.len(), 2);
            assert_eq!(vers[0].vers.to_string(), "1.2.0");
            assert_eq!(vers[1].vers.to_string(), "1.0.0");
            let lock_file = home
                .path("registry/locks/index")
                .join(format!("127.0.0.1@{name}.lock"));
            assert!(
                lock_file.exists(),
                "expected rank-24 lock {}",
                lock_file.display()
            );
        }

        // Subsequent prefetch of already-loaded crates issues zero requests.
        server.clear();
        client.prefetch(&names).expect("prefetch cached");
        assert!(server.requests().is_empty());

        // Malformed index (v < 1) and 404 (registry.index_missing).
        server.set_entry(RegistryEntry::new(
            format!("/{}", index::index_path("badv")),
            br#"{"name":"badv","vers":"1.0.0","deps":[],"cksum":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","features":{},"v":0}"#.to_vec(),
        ));
        let err = client.versions("badv").expect_err("v < 1");
        assert_eq!(err.code, "registry.malformed");
        let err = client.versions("nonexistent").expect_err("404");
        assert_eq!(err.code, "registry.index_missing");
    }

    struct ScriptedTransport {
        responses: Mutex<VecDeque<(String, u16, Vec<u8>)>>,
    }

    impl Transport for ScriptedTransport {
        fn get(&self, url: &RegistryUrl, _headers: &[(String, String)]) -> Result<HttpResponse> {
            let mut q = self.responses.lock().expect("queue");
            let (_expected, status, body) = q
                .pop_front()
                .unwrap_or_else(|| (url.to_string(), 404, b"not found".to_vec()));
            Ok(HttpResponse {
                status,
                headers: Vec::new(),
                body: Box::new(Cursor::new(body)),
            })
        }
    }

    #[test]
    fn test_resolve_lock_with_transport_crates_io_source() {
        let (_dir, ws, root_info, path_packages) = load_ws(
            "idx-crates-io-wire",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\npkg = \"^1.0\"\n",
        );
        let (home, host) = fixture_home("idx-crates-io-wire-home");
        let transport = Arc::new(ScriptedTransport {
            responses: Mutex::new(VecDeque::from([
                (
                    "config.json".to_string(),
                    200,
                    br#"{"dl":"https://static.crates.io/crates"}"#.to_vec(),
                ),
                (
                    "3/p/pkg".to_string(),
                    200,
                    format!(
                        "{}\n",
                        serde_json::json!({
                            "name": "pkg",
                            "vers": "1.0.0",
                            "deps": [],
                            "cksum": hex64('c'),
                            "features": {},
                            "yanked": false,
                            "v": 1
                        })
                    )
                    .into_bytes(),
                ),
            ])),
        });
        let req = ResolveRequest {
            workspace: &ws,
            root_info: &root_info,
            path_packages,
            existing_lock: None,
            generate_fresh: true,
            update_specs: Vec::new(),
            precise: None,
            msrv_cap: None,
        };
        let opts = IndexResolveOptions::default();
        let outcome = resolve_lock_with_transport(&host, &home, &req, &opts, transport)
            .expect("resolve with transport");
        let pkg = outcome
            .lock
            .packages
            .iter()
            .find(|p| p.name == "pkg")
            .expect("pkg");
        assert_eq!(
            pkg.source.as_ref().map(|s| s.render(outcome.lock.version)),
            Some("registry+https://github.com/rust-lang/crates.io-index".to_string())
        );
        ws.validate_lock(&host, &outcome.lock)
            .expect("validate crates.io lock");
    }
}
