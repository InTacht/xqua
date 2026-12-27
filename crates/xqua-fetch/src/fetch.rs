//! The fetch pipeline: validate the lock, fetch index entries and crates,
//! verify checksums, extract safely, publish CAS trees, package records, and
//! one fetch root.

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
use serde_json::json;
use sha2::{Digest, Sha256};
use xqua_cas::{Cas, TreeHash, canonical_json};
use xqua_eco_rust::{CargoLock, LockPackage, LockSource, manifest};
use xqua_home::Home;
use xqua_os::{Error, FileMode, Fs, Host, LockMode, Result, atomic_write, lock_with};

use crate::{
    cache::{CacheStore, sanitize_host},
    extract::{self, Limits},
    index,
    registry_url::RegistryUrl,
    transport::{self, NetworkConfig, Transport, UreqTransport},
};

/// `xqua fetch` inputs.
#[derive(Clone, Debug, Default)]
pub struct FetchOptions {
    /// `--manifest-path`.
    pub manifest_path: Option<PathBuf>,
    /// `--registry`.
    pub registry: Option<String>,
    /// `--offline`.
    pub offline: bool,
    /// `--refresh`.
    pub refresh: bool,
    /// `--jobs`.
    pub jobs: Option<u32>,
    /// `--no-retain` publishes without root locks (ranks 20, 29, 40) and may be collected by GC.
    pub no_retain: bool,
}

/// One fetch run's observed numbers.
#[derive(Clone, Debug)]
pub struct FetchReport {
    /// Registry packages considered.
    pub packages: usize,
    /// Crates downloaded and extracted.
    pub downloaded: usize,
    /// Package records written.
    pub records: usize,
    /// Trees published.
    pub trees: usize,
    /// Blobs published.
    pub blobs: usize,
    /// Bytes of extracted files published.
    pub bytes: u64,
    /// True when any CAS object, record, or root changed.
    pub changed: bool,
    /// Locked yanked versions that were fetched, for `fetch.yanked` events.
    pub yanked: Vec<(String, String)>,
    /// The fetch root id (without the `fetch-` prefix).
    pub root: String,
    /// The workspace manifest used.
    pub manifest_path: PathBuf,
    /// The lockfile read.
    pub lock_path: PathBuf,
    /// The worker bound accepted from `--jobs`.
    pub jobs: u32,
    /// The bytes of the lockfile that this run read.
    pub lock_bytes: Vec<u8>,
    /// Every registry package of it, in the order of [`locked_registry_trees`].
    pub locked: Vec<LockedTree>,
}

const DEFAULT_REGISTRY: &str = "https://index.crates.io/";
const CONFIG_CAP: u64 = 1024 * 1024;

/// Progress snapshot emitted during `xqua fetch` crate download/extraction.
#[derive(Clone, Copy, Debug)]
pub struct FetchProgress<'a> {
    /// Crates completed so far.
    pub done: usize,
    /// Total crates planned for download/extraction in this run.
    pub total: usize,
    /// `"<name> <version>"` of the crate that just completed, or `None` on start/final summary.
    pub crate_label: Option<&'a str>,
    /// Elapsed milliseconds since the fetch work phase started.
    pub elapsed_ms: u64,
    /// True on the final summary event after all crates finish.
    pub finished: bool,
}

/// A callback for [`FetchProgress`].
pub type FetchProgressCb<'a> = &'a (dyn Fn(FetchProgress<'_>) + Send + Sync);

/// What a caller of [`run_tracked_with`] wants to hear while the fetch runs.
#[derive(Clone, Copy, Default)]
pub struct FetchHooks<'a> {
    /// Crates start, complete, and finish.
    pub on_progress: Option<FetchProgressCb<'a>>,
    /// A crate that was not in the CAS is there now. Called by the thread that
    /// downloaded it, which holds no lock.
    pub on_crate: Option<&'a (dyn Fn(&LockedTree) + Send + Sync)>,
}

pub(crate) fn elapsed_ms(host: &Host<'_>, start_ns: u64) -> u64 {
    host.clock.mono_ns().saturating_sub(start_ns) / 1_000_000
}

/// Run `xqua fetch` with the production TLS transport.
pub fn run(host: &Host<'_>, home: &Home, options: &FetchOptions) -> Result<FetchReport> {
    let changed = AtomicBool::new(false);
    execute(
        host,
        home,
        options,
        &|net| Arc::new(UreqTransport::new(net)) as Arc<dyn Transport>,
        &changed,
        FetchHooks::default(),
    )
}

/// Run and also report whether anything was written, even when the run fails.
/// The CLI gates `fetch.failed` on this flag so a failure that changed nothing
/// stays silent.
pub fn run_tracked(
    host: &Host<'_>,
    home: &Home,
    options: &FetchOptions,
) -> (Result<FetchReport>, bool) {
    run_tracked_with(host, home, options, FetchHooks::default())
}

/// Run [`run_tracked`] with callbacks.
pub fn run_tracked_with(
    host: &Host<'_>,
    home: &Home,
    options: &FetchOptions,
    hooks: FetchHooks<'_>,
) -> (Result<FetchReport>, bool) {
    let changed = AtomicBool::new(false);
    let result = execute(
        host,
        home,
        options,
        &|net| Arc::new(UreqTransport::new(net)) as Arc<dyn Transport>,
        &changed,
        hooks,
    );
    (result, changed.load(Ordering::SeqCst))
}

/// Run the same pipeline over an injected transport. Crash campaigns and unit
/// tests use this seam so every step is driven without a socket.
pub fn run_with_transport(
    host: &Host<'_>,
    home: &Home,
    options: &FetchOptions,
    transport: Arc<dyn Transport>,
) -> Result<FetchReport> {
    let changed = AtomicBool::new(false);
    execute(
        host,
        home,
        options,
        &|_net| Arc::clone(&transport),
        &changed,
        FetchHooks::default(),
    )
}

fn execute(
    host: &Host<'_>,
    home: &Home,
    options: &FetchOptions,
    make_transport: &dyn Fn(&NetworkConfig) -> Arc<dyn Transport>,
    changed_flag: &AtomicBool,
    FetchHooks {
        on_progress,
        on_crate,
    }: FetchHooks<'_>,
) -> Result<FetchReport> {
    let config = home.config(host)?;
    let mut net = NetworkConfig::from_config(&config);
    if options.offline {
        net.offline = true;
    }
    let jobs = options.jobs.unwrap_or(config.jobs_cpu).clamp(1, 8);
    let (root_dir, manifest_path) =
        manifest::discover_root(host, options.manifest_path.as_deref())?;
    let lock_path = root_dir.join("Cargo.lock");
    let lock_bytes = CargoLock::read(host, &lock_path)?;
    let lock = CargoLock::parse(&lock_bytes)?;
    let workspace = manifest::load_workspace(host, &manifest_path)?;
    for warning in &workspace.warnings {
        eprintln!("warning: {warning}");
    }
    workspace.validate_lock(host, &lock)?;

    let registry_text = options.registry.as_deref().unwrap_or(DEFAULT_REGISTRY);
    let base = RegistryUrl::parse(registry_text)?;
    let host_name = base.host().to_string();
    if host_name != "index.crates.io" && !crate::registry_url::is_loopback(&host_name) {
        return Err(Error::operational(
            "registry.host_refused",
            format!("{registry_text}: the registry host is not allowed"),
        ));
    }
    let cache = CacheStore::new(home, host, &host_name);
    let transport: Arc<dyn Transport> = make_transport(&net);

    let canonical_lock = host
        .fs
        .canonicalize(&lock_path)
        .unwrap_or_else(|_| lock_path.clone());
    let canonical_text = canonical_lock
        .to_str()
        .ok_or_else(|| Error::operational("lock.parse", "Cargo.lock has a non-UTF-8 path"))?;
    let root_id = xqua_eco_rust::ids::lock_root_id(canonical_text);
    let root_path = home.path("state/roots").join(format!("fetch-{root_id}"));
    let root_lock_path = home
        .path("registry/locks/root")
        .join(format!("fetch-{root_id}.lock"));

    let packages = registry_packages(&lock);
    let cas = Cas::new(home, host);
    cleanup_staging(host, home);

    // Know whether anything needs the network before fetching config.json.
    let mut desired_trees = BTreeSet::new();
    let mut locked = BTreeMap::new();
    let mut work: Vec<PlanItem> = Vec::new();
    for package in &packages {
        let package = (*package).clone();
        let key = package_key(&package)?;
        let record_path = record_path(home, &key);
        match record_hit(host, &cas, &record_path, &package)? {
            Some(tree) => {
                locked.insert(key.clone(), locked_tree(&package, &tree)?);
                desired_trees.insert(tree);
            }
            None => work.push(PlanItem {
                key,
                package,
                record_path,
            }),
        }
    }
    let any_work = !work.is_empty();

    let mut report = FetchReport {
        packages: packages.len(),
        downloaded: 0,
        records: 0,
        trees: 0,
        blobs: 0,
        bytes: 0,
        changed: false,
        yanked: Vec::new(),
        root: root_id.clone(),
        manifest_path: manifest_path.clone(),
        lock_path: lock_path.clone(),
        jobs,
        lock_bytes,
        locked: Vec::new(),
    };

    // `config.json` is fetched before the first index or crate request and
    // never when every package is a record hit.
    let dl = if any_work {
        let config_url = base.join("config.json")?;
        let body = get_resource(
            home,
            host,
            &net,
            &transport,
            &cache,
            &cache.config_path(),
            &config_url,
            net.config_ttl_secs,
            options.refresh,
            CONFIG_CAP,
            false,
            &index_lock_name(&host_name, None),
        )?;
        Some(index::download_base(&body)?)
    } else {
        None
    };

    if any_work && net.offline {
        let package = &work[0].package;
        return Err(Error::operational(
            "registry.offline_miss",
            format!(
                "{} {} is not a package record hit",
                package.name, package.version
            ),
        ));
    }
    for item in &work {
        validate_name_version(&item.package.name, &item.package.version.to_string())?;
    }

    let mut phase_start = None;
    if any_work {
        let dl = dl.as_deref().ok_or_else(|| {
            Error::operational("registry.malformed", "no download base was loaded")
        })?;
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
        // A bounded pool: at most `jobs` workers pull from one shared queue
        // index, and each package holds its own rank-15 crate lock across
        // download and extraction.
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
                        match fetch_one(
                            host,
                            home,
                            &net,
                            &transport,
                            &cache,
                            &base,
                            dl,
                            &host_name,
                            item,
                            options,
                            &root_path,
                            &root_lock_path,
                            changed_flag,
                        ) {
                            Ok(outcome) => {
                                let locked = locked_tree(&item.package, &outcome.tree)?;
                                if let Some(on_crate) = on_crate {
                                    on_crate(&locked);
                                }
                                partial.locked.push((item.key.clone(), locked));
                                partial.merge(outcome);
                                if let Some(cb) = on_progress {
                                    let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
                                    let label =
                                        format!("{} {}", item.package.name, item.package.version);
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
                .map(|handle| handle.join().expect("fetch worker panicked"))
                .collect()
        });
        for result in results {
            let partial = result?;
            report.downloaded += partial.downloaded;
            report.records += partial.records;
            report.blobs += partial.blobs;
            report.bytes += partial.bytes;
            report.yanked.extend(partial.yanked);
            report.changed |= partial.changed;
            desired_trees.extend(partial.trees);
            locked.extend(partial.locked);
        }
    }

    // Cached packages may still be missing from the root (a first run after a
    // crash, or a fresh lock path). Read the current root without a lock; enter
    // the publish gate (20s -> 29s -> drop 20s) and take rank 40 once only
    // when a desired tree is actually absent.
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
    for package in &packages {
        report.locked.extend(locked.remove(&package_key(package)?));
    }
    Ok(report)
}

/// One package that still needs a crate download.
struct PlanItem {
    key: String,
    package: LockPackage,
    record_path: PathBuf,
}

/// What one package contributed to the run.
struct Outcome {
    tree: String,
    downloaded: usize,
    records: usize,
    blobs: usize,
    bytes: u64,
    yanked: Vec<(String, String)>,
    changed: bool,
}

impl Outcome {
    fn hit(tree: String) -> Self {
        Outcome {
            tree,
            downloaded: 0,
            records: 0,
            blobs: 0,
            bytes: 0,
            yanked: Vec::new(),
            changed: false,
        }
    }

    fn published(tree: String, blobs: usize, bytes: u64, yanked: Vec<(String, String)>) -> Self {
        Outcome {
            tree,
            downloaded: 1,
            records: 1,
            blobs,
            bytes,
            yanked,
            changed: true,
        }
    }
}

/// The numbers one worker accumulates across the packages it processes.
#[derive(Default)]
struct Partial {
    downloaded: usize,
    records: usize,
    blobs: usize,
    bytes: u64,
    yanked: Vec<(String, String)>,
    trees: Vec<String>,
    locked: Vec<(String, LockedTree)>,
    changed: bool,
}

impl Partial {
    fn merge(&mut self, outcome: Outcome) {
        self.downloaded += outcome.downloaded;
        self.records += outcome.records;
        self.blobs += outcome.blobs;
        self.bytes += outcome.bytes;
        self.yanked.extend(outcome.yanked);
        self.changed |= outcome.changed;
        self.trees.push(outcome.tree);
    }
}

/// Removes the temp crate, its attribution marker, and the staging tree on
/// drop, so every error return and failpoint leaves no leak behind.
struct StagingGuard<'a> {
    fs: &'a dyn Fs,
    home: &'a Home,
    tmp_crate: PathBuf,
    marker: PathBuf,
    staging: PathBuf,
}

impl Drop for StagingGuard<'_> {
    fn drop(&mut self) {
        let _ = self.fs.remove_file(&self.tmp_crate);
        let _ = self.fs.remove_file(&self.marker);
        remove_staging(self.home, &self.staging);
    }
}

pub(crate) fn acquire_publish_gate(
    host: &Host<'_>,
    home: &Home,
) -> Result<Box<dyn xqua_os::LockHandle>> {
    let home = home.renew_lock_deadline(host.clock.mono_ns());
    let roots = lock_with(
        host.fs,
        &home.path("state/roots.lock"),
        LockMode::Shared,
        home.lock_deadline_ns(),
        host.clock,
    )?;
    let home = home.renew_lock_deadline(host.clock.mono_ns());
    let publish = lock_with(
        host.fs,
        &home.path("state/roots-publish.lock"),
        LockMode::Shared,
        home.lock_deadline_ns(),
        host.clock,
    )?;
    drop(roots);
    Ok(publish)
}

pub(crate) fn insert_root_tree(
    host: &Host<'_>,
    home: &Home,
    root_path: &Path,
    root_lock_path: &Path,
    tree: &str,
) -> Result<()> {
    let home = &home.renew_lock_deadline(host.clock.mono_ns());
    let root_lock = lock_with(
        host.fs,
        root_lock_path,
        LockMode::Exclusive,
        home.lock_deadline_ns(),
        host.clock,
    )?;
    let mut keys = read_root(host, root_path)?;
    if keys.insert(tree.to_string()) {
        write_root(host, home, root_path, &keys)?;
    }
    drop(root_lock);
    host.fp
        .check("fetch.publish.after_root")
        .map_err(Error::from_fault)?;
    Ok(())
}

/// Fetch one package under rank 15 (download and extraction), the parallel
/// publish gate (`20s -> 29s -> drop 20s`), and per-root rank 40 (`read_root ->
/// insert -> write_root`). The index lock at rank 24 is taken and released
/// inside [`get_resource`] before rank 20 is acquired.
#[allow(clippy::too_many_arguments)]
fn fetch_one(
    host: &Host<'_>,
    home: &Home,
    net: &NetworkConfig,
    transport: &Arc<dyn Transport>,
    cache: &CacheStore<'_>,
    base: &RegistryUrl,
    dl: &str,
    host_name: &str,
    item: &PlanItem,
    options: &FetchOptions,
    root_path: &Path,
    root_lock_path: &Path,
    changed_flag: &AtomicBool,
) -> Result<Outcome> {
    // `--lock-timeout` bounds one wait, not the whole fetch: the deadline is
    // renewed before each blocking wait, or a fetch that outlasts the timeout
    // fails on its own workers' contention.
    let home = &home.renew_lock_deadline(host.clock.mono_ns());
    let cas = &Cas::new(home, host);
    let package = &item.package;
    let version = package.version.to_string();
    let crate_lock_path = home
        .path("registry/locks/crate")
        .join(format!("{}-{}.lock", package.name, version));
    // Rank 15: one crate download, checksum, and extraction. It is held across
    // the rank-24 index fetch and released only after the publish window.
    let _crate = lock_with(
        host.fs,
        &crate_lock_path,
        LockMode::Exclusive,
        home.lock_deadline_ns(),
        host.clock,
    )?;
    // The loser of a crate-lock race re-reads the record and does no second
    // download.
    if let Some(tree) = record_hit(host, cas, &item.record_path, package)? {
        return Ok(Outcome::hit(tree));
    }
    // Rank 24 is taken and released by `get_resource` before rank 20.
    let entry = match package.source.as_ref() {
        Some(_source) => {
            let index_body = get_resource(
                home,
                host,
                net,
                transport,
                cache,
                &cache.index_path(&index::index_path(&package.name)),
                &base.join(&index::index_path(&package.name))?,
                net.index_ttl_secs,
                options.refresh,
                net.max_index_bytes,
                true,
                &index_lock_name(host_name, Some(&package.name)),
            )?;
            index::entry_for(&index_body, &package.name, &version)?
        }
        None => unreachable!("registry packages have a source"),
    };
    let mut yanked = Vec::new();
    if entry.yanked {
        yanked.push((package.name.clone(), version.clone()));
    }
    let checksum = package.checksum.as_deref().ok_or_else(|| {
        Error::operational(
            "lock.checksum_missing",
            format!("{} {version} has no checksum", package.name),
        )
    })?;
    let url = index::download_url(dl, host_name, &package.name, &version, &entry.checksum)?;
    let random =
        xqua_os::random_16_hex().map_err(|e| Error::operational("fetch.tmp", e.to_string()))?;
    let tmp_root = home.path("registry/tmp");
    let tmp_crate = tmp_root.join(format!("{random}.crate"));
    let marker = tmp_root.join(format!("{random}.crate.meta"));
    // The staging dir's name carries its crate, so the attribution exists
    // the moment the directory does: a crash right after `create_dir_all`
    // leaves a dir that startup cleanup can still remove under this crate's
    // rank-15 lock.
    let staging = tmp_root.join(staging_name(&random, &package.name, &version));
    let label = format!("{} {version}", package.name);
    let guard = StagingGuard {
        fs: host.fs,
        home,
        tmp_crate: tmp_crate.clone(),
        marker: marker.clone(),
        staging: staging.clone(),
    };
    // Write the attribution marker before the crate so startup cleanup can
    // remove a stale temp crate only under this crate's rank-15 lock.
    host.fs
        .write_new(&marker, label.as_bytes(), FileMode::Private)
        .map_err(|e| Error::from_io("crate.staging", e))?;
    host.fs
        .create_dir_all(&staging)
        .map_err(|e| Error::from_io("crate.staging", e))?;
    host.fp
        .check("fetch.staging.after_create")
        .map_err(Error::from_fault)?;
    let digest = download(host, net, transport, &url, &tmp_crate)?;
    if digest != entry.checksum {
        return Err(Error::invariant(
            "registry.checksum_mismatch",
            format!(
                "{} {version}: index {} but the downloaded crate hashes to {digest}",
                package.name, entry.checksum
            ),
        ));
    }
    if digest != checksum {
        return Err(Error::invariant(
            "registry.lock_index_mismatch",
            format!(
                "{} {version}: lock checksum {checksum} differs from the index",
                package.name
            ),
        ));
    }
    host.fp
        .check("fetch.download.after_checksum")
        .map_err(Error::from_fault)?;
    let staged = {
        let file = host
            .fs
            .open_read(&tmp_crate)
            .map_err(|e| Error::from_io("fetch.crate_open", e))?;
        let mut decoder = GzDecoder::new(file);
        extract::extract(
            host,
            &mut decoder,
            &package.name,
            &version,
            &staging,
            &Limits::default(),
        )?
    };
    // Parallel publish gate: acquire 20s -> 29s -> drop 20s so parallel
    // workers publish CAS blobs/trees/records concurrently while honoring GC's
    // 20x turnstile and 29x drain.
    let _publish = if options.no_retain {
        None
    } else {
        Some(acquire_publish_gate(host, home)?)
    };
    let home = &home.renew_lock_deadline(host.clock.mono_ns());
    let cas = &Cas::new(home, host);
    // Re-check under (15x, 29s): another process may have published after this
    // row was planned.
    if let Some(tree) = record_hit(host, cas, &item.record_path, package)? {
        if !options.no_retain {
            insert_root_tree(host, home, root_path, root_lock_path, &tree)?;
        }
        return Ok(Outcome::hit(tree));
    }
    // From here a failure may already have written blobs, so the run counts
    // as changed whether or not the publish completes.
    changed_flag.store(true, Ordering::SeqCst);
    let (tree, blobs, bytes) = extract::publish(host, home, &staged)?;
    let record = PackageRecord {
        v: 1,
        registry_source: source_wire(package),
        name: package.name.clone(),
        version: version.clone(),
        checksum_sha256: checksum.to_string(),
        tree: tree.as_str().to_string(),
        files: staged.files.len() as u64,
        bytes,
        fetched_at: host.clock.wall_ms(),
    };
    let record_bytes = canonical_json(&record)?;
    atomic_write(
        host.fs,
        &home.cas_tmp(),
        &item.record_path,
        &record_bytes,
        FileMode::Private,
    )
    .map_err(|e| Error::from_io("fetch.record_write", e))?;
    host.fp
        .check("fetch.publish.after_record")
        .map_err(Error::from_fault)?;
    if !options.no_retain {
        insert_root_tree(host, home, root_path, root_lock_path, tree.as_str())?;
    }
    drop(_publish);
    drop(guard);
    host.fp
        .check("fetch.publish.after_staging_removal")
        .map_err(Error::from_fault)?;
    Ok(Outcome::published(
        tree.as_str().to_string(),
        blobs.len(),
        bytes,
        yanked,
    ))
}

/// Every registry or sparse package in the lock.
fn registry_packages(lock: &CargoLock) -> Vec<&LockPackage> {
    let mut packages: Vec<&LockPackage> = lock
        .packages
        .iter()
        .filter(|package| {
            matches!(
                package.source,
                Some(LockSource::Registry { .. } | LockSource::Sparse { .. })
            )
        })
        .collect();
    packages.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));
    packages
}

/// The source of a lock package as the lock writes it; empty without one.
pub fn source_wire(package: &LockPackage) -> String {
    match &package.source {
        Some(LockSource::Registry { wire, .. })
        | Some(LockSource::Sparse { wire, .. })
        | Some(LockSource::Git { wire, .. }) => wire.clone(),
        None => String::new(),
    }
}

/// The framed package record key.
fn package_key(package: &LockPackage) -> Result<String> {
    let checksum = package.checksum.as_deref().ok_or_else(|| {
        Error::operational(
            "lock.checksum_missing",
            format!("{} {} has no checksum", package.name, package.version),
        )
    })?;
    Ok(xqua_eco_rust::ids::package_key(
        &source_wire(package),
        &package.name,
        &package.version.to_string(),
        checksum,
    ))
}

fn record_path(home: &Home, key: &str) -> PathBuf {
    home.path("pkgs").join(&key[..2]).join(key)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PackageRecord {
    v: u32,
    registry_source: String,
    name: String,
    version: String,
    checksum_sha256: String,
    tree: String,
    files: u64,
    bytes: u64,
    fetched_at: u64,
}

/// One locked registry package and the CAS tree its fetch record names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockedTree {
    /// Package name.
    pub name: String,
    /// Exact version.
    pub version: String,
    /// The registry source as the lock writes it.
    pub source: String,
    /// The lock checksum (SHA-256 of the `.crate` file).
    pub checksum: String,
    /// The extracted tree.
    pub tree: TreeHash,
}

/// Read-only lookup of every registry package in `lock`, in name and version
/// order. The first package without a fetched record, tree, or blob exits 2
/// `conformance.sources_missing`. Never touches the network or a lock.
pub fn locked_registry_trees(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    lock: &CargoLock,
) -> Result<Vec<LockedTree>> {
    // Each record hit reads its tree and stats every blob it names; packages
    // are checked by up to eight threads and reported in lock order.
    let packages = registry_packages(lock);
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 8);
    let chunk = packages.len().div_ceil(threads).max(1);
    let parts: Vec<Result<Vec<LockedTree>>> = std::thread::scope(|scope| {
        let handles: Vec<_> = packages
            .chunks(chunk)
            .map(|part| scope.spawn(move || locked_trees(host, home, cas, part)))
            .collect();
        handles
            .into_iter()
            .map(|handle| {
                handle.join().unwrap_or_else(|_| {
                    Err(Error::invariant(
                        "fetch.worker",
                        "a record check worker panicked",
                    ))
                })
            })
            .collect()
    });
    let mut out = Vec::with_capacity(packages.len());
    for part in parts {
        out.extend(part?);
    }
    Ok(out)
}

fn locked_trees(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    packages: &[&LockPackage],
) -> Result<Vec<LockedTree>> {
    let mut out = Vec::new();
    for &package in packages {
        let missing = || {
            Error::operational(
                "conformance.sources_missing",
                format!(
                    "{} {} is not fetched; run xqua fetch (--via cargo builds only from fetched sources)",
                    package.name, package.version
                ),
            )
        };
        if package.checksum.is_none() {
            return Err(missing());
        }
        let key = package_key(package)?;
        let tree = record_hit(host, cas, &record_path(home, &key), package)?.ok_or_else(missing)?;
        out.push(locked_tree(package, &tree)?);
    }
    Ok(out)
}

fn locked_tree(package: &LockPackage, tree: &str) -> Result<LockedTree> {
    Ok(LockedTree {
        name: package.name.clone(),
        version: package.version.to_string(),
        source: source_wire(package),
        checksum: package.checksum.clone().unwrap_or_default(),
        tree: TreeHash::parse(tree.to_string())?,
    })
}

/// A record hit needs the tree and every blob it names to exist.
fn record_hit(
    host: &Host<'_>,
    cas: &Cas<'_>,
    record_path: &Path,
    package: &LockPackage,
) -> Result<Option<String>> {
    let bytes = match host.fs.read(record_path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Ok(None),
    };
    let record: PackageRecord = match serde_json::from_slice(&bytes) {
        Ok(record) => record,
        Err(_) => return Ok(None),
    };
    if record.v != 1 || record.name != package.name || record.version != package.version.to_string()
    {
        return Ok(None);
    }
    let tree = match TreeHash::parse(record.tree.clone()) {
        Ok(tree) => tree,
        Err(_) => return Ok(None),
    };
    let manifest = match cas.get_tree(&tree) {
        Ok(manifest) => manifest,
        Err(_) => return Ok(None),
    };
    let value: serde_json::Value = match serde_json::from_slice(&manifest) {
        Ok(value) => value,
        Err(_) => return Ok(None),
    };
    let Some(entries) = value.get("entries").and_then(serde_json::Value::as_array) else {
        return Ok(None);
    };
    for entry in entries {
        let Some(blob) = entry.get("blob").and_then(serde_json::Value::as_str) else {
            return Ok(None);
        };
        if !cas.key_exists(blob)? {
            return Ok(None);
        }
    }
    Ok(Some(tree.as_str().to_string()))
}

pub(crate) fn read_root(host: &Host<'_>, path: &Path) -> Result<BTreeSet<String>> {
    let bytes = match host.fs.read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(e) => return Err(Error::from_io("fetch.root_read", e)),
    };
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| Error::invariant("fetch.root_corrupt", e.to_string()))?;
    Ok(value
        .get("keys")
        .and_then(serde_json::Value::as_array)
        .map(|keys| {
            keys.iter()
                .filter_map(|key| key.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default())
}

pub(crate) fn write_root(
    host: &Host<'_>,
    home: &Home,
    path: &Path,
    keys: &BTreeSet<String>,
) -> Result<()> {
    let body =
        canonical_json(&json!({"kind": "retained", "keys": keys.iter().collect::<Vec<_>>() }))?;
    atomic_write(host.fs, &home.cas_tmp(), path, &body, FileMode::Private)
        .map_err(|e| Error::from_io("fetch.root_write", e))
}

/// Validate a crate name and version before using them in a lock file name.
fn validate_name_version(name: &str, version: &str) -> Result<()> {
    let valid = |text: &str| {
        !text.is_empty()
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'+' | b'-'))
    };
    if !valid(name) || !valid(version) {
        return Err(Error::operational(
            "registry.malformed",
            format!("{name} {version}: unsafe name or version for a lock file name"),
        ));
    }
    Ok(())
}

/// The rank-24 lock file name: `<host>.lock` for `config.json`, and
/// `<host>@<crate>.lock` for one crate's index file. Crate names are validated
/// before any lock is named from them.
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
pub(crate) fn get_resource(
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
    // Rank 24: one fetch and cache write per index file (or `config.json`),
    // so different crates revalidate in parallel and the same file is fetched
    // once.
    let lock_path = home.path("registry/locks/index").join(lock_name);
    let _lock = lock_with(
        host.fs,
        &lock_path,
        LockMode::Exclusive,
        home.renew_lock_deadline(host.clock.mono_ns())
            .lock_deadline_ns(),
        host.clock,
    )?;
    // Another process may have refreshed it while we waited.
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

/// Download a crate to `dest`, streaming SHA-256 with a 100 MiB cap and the
/// retry set. Returns the lowercase hex digest.
fn download(
    host: &Host<'_>,
    net: &NetworkConfig,
    transport: &Arc<dyn Transport>,
    url: &RegistryUrl,
    dest: &Path,
) -> Result<String> {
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
                host.fp
                    .check("fetch.download.after_temp")
                    .map_err(Error::from_fault)?;
                let mut body = response.body;
                let mut hasher = Sha256::new();
                let mut total = 0u64;
                let mut chunk = 0u64;
                let mut mark = 0u64;
                let mut buffer = [0u8; 64 * 1024];
                let mut failed = false;
                loop {
                    match body.read(&mut buffer) {
                        Ok(0) => break,
                        Ok(read) => {
                            total += read as u64;
                            if total > net.max_crate_bytes {
                                let _ = host.fs.remove_file(dest);
                                return Err(Error::operational(
                                    "registry.body_too_large",
                                    format!("{url} exceeds {} bytes", net.max_crate_bytes),
                                ));
                            }
                            hasher.update(&buffer[..read]);
                            if let Err(e) = writer.write_all(&buffer[..read]) {
                                let _ = host.fs.remove_file(dest);
                                return Err(Error::from_io("fetch.download_write", e));
                            }
                            if total - mark >= 1024 * 1024 {
                                host.fp
                                    .check(&format!("fetch.download.chunk.{chunk}"))
                                    .map_err(Error::from_fault)?;
                                chunk += 1;
                                mark = total;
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
                host.fp
                    .check("fetch.download.eof")
                    .map_err(Error::from_fault)?;
                host.fs
                    .sync_file(dest)
                    .map_err(|e| Error::from_io("fetch.download_sync", e))?;
                return Ok(hex::encode(hasher.finalize()));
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

/// The seam has no directory removal, so staging cleanup uses the real
/// filesystem (`ceiling: std remove_dir_all outside the Fs seam, revisit: when
/// the seam gains directory removal`). A path is removed only when it is
/// lexically strictly inside the home's `registry/` tree without `..`, no
/// component from `<home>/registry` down to the path itself is a symlink
/// (`symlink_metadata`), and its canonical path is strictly inside the
/// canonical `registry/`. A symlinked `registry` or `registry/tmp` that points
/// outside the home therefore never leads a removal there.
fn remove_staging(home: &Home, staging: &Path) {
    let registry = home.path("registry");
    let lexical = staging != registry
        && staging.starts_with(&registry)
        && !staging
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir));
    if !lexical {
        return;
    }
    let Ok(below) = staging.strip_prefix(home.root()) else {
        return;
    };
    let mut current = home.root().to_path_buf();
    for part in below.components() {
        current.push(part);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if !meta.file_type().is_symlink() => {}
            _ => return,
        }
    }
    let (Ok(canonical_registry), Ok(canonical)) = (
        std::fs::canonicalize(&registry),
        std::fs::canonicalize(staging),
    ) else {
        return;
    };
    if canonical != canonical_registry && canonical.starts_with(&canonical_registry) {
        let _ = std::fs::remove_dir_all(staging);
    }
}

fn modified_ms(host: &Host<'_>, path: &Path) -> Option<u64> {
    host.fs
        .metadata(path)
        .ok()
        .and_then(|meta| meta.modified_ms)
}

/// `<32 hex>@<name>@<version>`: neither a crate name nor a SemVer version
/// contains `@`.
fn staging_name(random: &str, name: &str, version: &str) -> String {
    format!("{random}@{name}@{version}")
}

/// The crate a staging dir belongs to, from its name, or from the
/// `.xqua-staging` marker inside a dir an earlier release created.
fn staging_label(host: &Host<'_>, path: &Path, dir_name: &str) -> Option<(String, String)> {
    let mut parts = dir_name.splitn(3, '@');
    if let (Some(random), Some(name), Some(version)) = (parts.next(), parts.next(), parts.next())
        && random.len() == 32
        && random.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Some((name.to_string(), version.to_string()));
    }
    let bytes = host.fs.read(&path.join(".xqua-staging")).ok()?;
    marker_label(&bytes).map(|(name, version)| (name.to_string(), version.to_string()))
}

fn marker_label(bytes: &[u8]) -> Option<(&str, &str)> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut parts = text.split_whitespace();
    Some((parts.next()?, parts.next()?))
}

/// Take the crate's rank-15 lock without waiting. `None` means a live
/// download holds it, or the marker does not name a valid crate. The caller
/// keeps the handle while it removes the stale artifact.
fn try_crate_lock(
    host: &Host<'_>,
    home: &Home,
    name: &str,
    version: &str,
) -> Option<Box<dyn xqua_os::LockHandle>> {
    validate_name_version(name, version).ok()?;
    let lock_path = home
        .path("registry/locks/crate")
        .join(format!("{name}-{version}.lock"));
    xqua_os::try_lock_with(host.fs, &lock_path, LockMode::Exclusive)
        .ok()
        .flatten()
}

/// Remove staging directories and temp `.crate` files older than one hour,
/// but only after taking the crate's rank-15 lock non-blockingly, so a live
/// download is never deleted. The attribution marker written beside each temp
/// crate names the crate whose lock protects it.
pub fn cleanup_staging(host: &Host<'_>, home: &Home) {
    let tmp = home.path("registry/tmp");
    let entries = match host.fs.read_dir(&tmp) {
        Ok(entries) => entries,
        Err(_) => return,
    };
    let now = host.clock.wall_ms();
    let one_hour = 60 * 60 * 1000;
    for entry in entries {
        let path = tmp.join(&entry.name);
        if entry.is_dir {
            let Some(modified) = modified_ms(host, &path) else {
                continue;
            };
            if now.saturating_sub(modified) < one_hour {
                continue;
            }
            let Some((name, version)) = staging_label(host, &path, &entry.name) else {
                continue;
            };
            if let Some(_lock) = try_crate_lock(host, home, &name, &version) {
                remove_staging(home, &path);
            }
        } else if let Some(base) = entry.name.strip_suffix(".crate.meta") {
            let crate_path = tmp.join(format!("{base}.crate"));
            let modified = [modified_ms(host, &path), modified_ms(host, &crate_path)]
                .into_iter()
                .flatten()
                .max();
            let Some(modified) = modified else {
                continue;
            };
            if now.saturating_sub(modified) < one_hour {
                continue;
            }
            let Ok(bytes) = host.fs.read(&path) else {
                continue;
            };
            let Some((name, version)) = marker_label(&bytes) else {
                continue;
            };
            if let Some(_lock) = try_crate_lock(host, home, name, version) {
                let _ = host.fs.remove_file(&crate_path);
                let _ = host.fs.remove_file(&path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        io::Cursor,
        sync::{Arc, Mutex},
        time::Duration,
    };

    use xqua_home::MapEnv;
    use xqua_os::Host;

    use super::*;
    use crate::transport::{HttpResponse, NetworkConfig, Transport};

    type Queue = VecDeque<(u16, Vec<(String, String)>, Vec<u8>)>;

    struct Fake {
        queue: Mutex<Queue>,
        log: Mutex<Vec<Vec<(String, String)>>>,
    }

    impl Fake {
        fn new() -> Self {
            Fake {
                queue: Mutex::new(VecDeque::new()),
                log: Mutex::new(Vec::new()),
            }
        }

        fn push(&self, status: u16, headers: Vec<(String, String)>, body: &[u8]) {
            self.queue
                .lock()
                .expect("queue")
                .push_back((status, headers, body.to_vec()));
        }

        fn log(&self) -> Vec<Vec<(String, String)>> {
            self.log.lock().expect("log").clone()
        }
    }

    impl Transport for Fake {
        fn get(&self, _url: &RegistryUrl, headers: &[(String, String)]) -> Result<HttpResponse> {
            self.log.lock().expect("log").push(headers.to_vec());
            let (status, headers, body) = self
                .queue
                .lock()
                .expect("queue")
                .pop_front()
                .unwrap_or((500, Vec::new(), Vec::new()));
            Ok(HttpResponse {
                status,
                headers,
                body: Box::new(Cursor::new(body)),
            })
        }
    }

    fn fixture() -> (Home, Host<'static>) {
        let root = xqua_test_support::home("fetch-conditional");
        let host = Host::real();
        let env = MapEnv::new().with_var("XQUA_HOME", root.to_string_lossy().into_owned());
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure");
        (home, host)
    }

    fn net() -> NetworkConfig {
        let config = xqua_home::Config {
            registry_request_timeout_secs: 5,
            ..xqua_home::Config::default()
        };
        NetworkConfig::from_config(&config)
    }

    #[test]
    fn test_remove_staging_stays_inside_registry() {
        let (home, _host) = fixture();
        let inside = home.path("registry/tmp/0123456789abcdef");
        std::fs::create_dir_all(inside.join("src")).expect("inside");
        let outside = home.path("cas/keep");
        std::fs::create_dir_all(&outside).expect("outside");
        // Outside the registry tree, the registry root itself, and a path
        // that climbs out with `..` are all refused.
        remove_staging(&home, &outside);
        remove_staging(&home, &home.path("registry"));
        remove_staging(&home, &home.path("registry/tmp/../../cas/keep"));
        assert!(outside.is_dir(), "a path outside registry/ was removed");
        assert!(home.path("registry/tmp").is_dir());
        remove_staging(&home, &inside);
        assert!(!inside.exists());
    }

    #[cfg(unix)]
    #[test]
    fn test_remove_staging_refuses_symlinked_registry_tmp() {
        let (home, _host) = fixture();
        // `registry/tmp` is a symlink to a directory outside the home.
        let outside = home.root().with_file_name(format!(
            "{}-outside",
            home.root().file_name().unwrap().to_string_lossy()
        ));
        let victim = outside.join("0123456789abcdef");
        std::fs::create_dir_all(victim.join("src")).expect("victim");
        std::fs::write(victim.join("src/keep.rs"), "keep").expect("keep");
        std::fs::write(victim.join(".xqua-staging"), "alpha 1.0.0").expect("marker");
        let tmp = home.path("registry/tmp");
        let _ = std::fs::remove_dir_all(&tmp);
        std::os::unix::fs::symlink(&outside, &tmp).expect("symlink tmp");
        remove_staging(&home, &tmp.join("0123456789abcdef"));
        assert!(
            victim.join("src/keep.rs").is_file(),
            "a staging removal followed a symlinked registry/tmp outside the home"
        );
        // Startup cleanup walks the same path and must not delete it either.
        let old = std::time::SystemTime::now() - Duration::from_secs(2 * 60 * 60);
        std::fs::File::open(&victim)
            .expect("open victim")
            .set_modified(old)
            .expect("mtime");
        cleanup_staging(&Host::real(), &home);
        assert!(
            victim.join("src/keep.rs").is_file(),
            "cleanup deleted outside"
        );
        // A symlinked `registry` itself is refused the same way.
        std::fs::remove_file(&tmp).expect("unlink tmp");
        let registry = home.path("registry");
        let moved = home.root().with_file_name(format!(
            "{}-registry",
            home.root().file_name().unwrap().to_string_lossy()
        ));
        std::fs::rename(&registry, &moved).expect("move registry");
        std::fs::create_dir_all(moved.join("tmp/0123456789abcdef")).expect("victim 2");
        std::os::unix::fs::symlink(&moved, &registry).expect("symlink registry");
        remove_staging(&home, &home.path("registry/tmp/0123456789abcdef"));
        assert!(moved.join("tmp/0123456789abcdef").is_dir());
    }

    #[test]
    fn test_registry_conditional() {
        let (home, host) = fixture();
        let cache = CacheStore::new(&home, &host, "127.0.0.1");
        let body_path = cache.index_path("3/s/ser");
        let url = RegistryUrl::parse("http://127.0.0.1:1/3/s/ser").expect("url");
        let fake = Arc::new(Fake::new());
        fake.push(200, vec![("ETag".to_string(), "\"e1\"".to_string())], b"v1");
        fake.push(304, vec![("ETag".to_string(), "\"e1\"".to_string())], b"");
        fake.push(200, vec![("ETag".to_string(), "\"e2\"".to_string())], b"v2");
        let transport: Arc<dyn Transport> = fake.clone();
        // First fetch.
        let body = get_resource(
            &home,
            &host,
            &net(),
            &transport,
            &cache,
            &body_path,
            &url,
            600,
            false,
            1024,
            true,
            "127.0.0.1.lock",
        )
        .expect("first");
        assert_eq!(body, b"v1");
        assert_eq!(fake.log().len(), 1);
        // A fresh hit makes no request.
        let body = get_resource(
            &home,
            &host,
            &net(),
            &transport,
            &cache,
            &body_path,
            &url,
            600,
            false,
            1024,
            true,
            "127.0.0.1.lock",
        )
        .expect("fresh");
        assert_eq!(body, b"v1");
        assert_eq!(fake.log().len(), 1);
        // A zero TTL revalidates with If-None-Match and reuses the body on 304.
        let body = get_resource(
            &home,
            &host,
            &net(),
            &transport,
            &cache,
            &body_path,
            &url,
            0,
            false,
            1024,
            true,
            "127.0.0.1.lock",
        )
        .expect("revalidate");
        assert_eq!(body, b"v1");
        assert_eq!(fake.log().len(), 2);
        assert!(
            fake.log()[1].iter().any(
                |(name, value)| name.eq_ignore_ascii_case("if-none-match") && value == "\"e1\""
            )
        );
        // --refresh ignores the TTL and accepts a new body.
        let body = get_resource(
            &home,
            &host,
            &net(),
            &transport,
            &cache,
            &body_path,
            &url,
            600,
            true,
            1024,
            true,
            "127.0.0.1.lock",
        )
        .expect("refresh");
        assert_eq!(body, b"v2");
        assert_eq!(fake.log().len(), 3);
    }

    #[test]
    fn test_registry_ttl() {
        let (home, host) = fixture();
        let cache = CacheStore::new(&home, &host, "127.0.0.1");
        let body_path = cache.index_path("3/s/ser");
        // An explicit TTL of zero always revalidates; a large TTL never does.
        cache
            .store(&body_path, b"body", Some("\"e\"".to_string()), None, 200, 0)
            .expect("store");
        let meta = cache.read(&body_path).expect("read").1;
        assert!(cache.fresh(&meta, 600, 599_999));
        assert!(!cache.fresh(&meta, 600, 600_000));
        // Offline serves a stale but valid cache.
        let url = RegistryUrl::parse("http://127.0.0.1:1/3/s/ser").expect("url");
        let fake: Arc<dyn Transport> = Arc::new(Fake::new());
        let mut offline = net();
        offline.offline = true;
        let body = get_resource(
            &home,
            &host,
            &offline,
            &fake,
            &cache,
            &body_path,
            &url,
            0,
            false,
            1024,
            true,
            "127.0.0.1.lock",
        )
        .expect("offline stale");
        assert_eq!(body, b"body");
    }

    #[test]
    fn test_registry_redirect_and_http_mapping() {
        let (home, host) = fixture();
        let cache = CacheStore::new(&home, &host, "127.0.0.1");
        let url = RegistryUrl::parse("http://127.0.0.1:1/3/s/ser").expect("url");
        let fake = Arc::new(Fake::new());
        fake.push(
            302,
            vec![("Location".to_string(), "https://evil.example/".to_string())],
            b"",
        );
        let transport: Arc<dyn Transport> = fake.clone();
        let error = get_resource(
            &home,
            &host,
            &net(),
            &transport,
            &cache,
            &cache.index_path("3/s/ser"),
            &url,
            600,
            false,
            1024,
            true,
            "127.0.0.1.lock",
        )
        .expect_err("redirect");
        assert_eq!(error.code, "registry.redirect_refused");

        let fake = Arc::new(Fake::new());
        fake.push(404, Vec::new(), b"");
        let transport: Arc<dyn Transport> = fake.clone();
        let error = get_resource(
            &home,
            &host,
            &net(),
            &transport,
            &cache,
            &cache.index_path("3/s/ser"),
            &url,
            600,
            false,
            1024,
            true,
            "127.0.0.1.lock",
        )
        .expect_err("missing");
        assert_eq!(error.code, "registry.index_missing");
    }

    #[test]
    fn test_registry_offline_miss() {
        let (home, host) = fixture();
        let cache = CacheStore::new(&home, &host, "127.0.0.1");
        let url = RegistryUrl::parse("http://127.0.0.1:1/3/s/ser").expect("url");
        let fake: Arc<dyn Transport> = Arc::new(Fake::new());
        let mut offline = net();
        offline.offline = true;
        let error = get_resource(
            &home,
            &host,
            &offline,
            &fake,
            &cache,
            &cache.index_path("3/s/ser"),
            &url,
            600,
            false,
            1024,
            true,
            "127.0.0.1.lock",
        )
        .expect_err("offline");
        assert_eq!(error.code, "registry.offline_miss");
        let _ = Duration::from_secs(1);
    }
}
