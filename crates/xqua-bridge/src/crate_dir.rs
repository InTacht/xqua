//! One directory per registry crate, shared by every `Cargo.lock` that
//! contains the crate. The native engine compiles from these directories.
//!
//! ```text
//! <home>/build/vendor/c/<crate_id>/            only what is listed here
//!     .xqua-crate.json                         0644, a function of the crate
//!     <name>-<version>/                        dirs 0755, files 0644 or 0755
//! <home>/build/vendor/staging/c-<random>/      0700 while being written
//! <home>/build/vendor/crates.lock              rank 16
//! ```
//!
//! `crate_id` covers source, name, version, checksum, and content, so an equal
//! path means equal bytes, and a path that an output contains stays right.
//!
//! A run holds rank 16 and the rank 21 lock of its lock set shared to its
//! end. Missing crates are staged and renamed into place under these shared
//! locks. A bad crate is only ever removed, under rank 16 exclusive with no
//! other lock held; the next round writes it again.
//!
//! Where the kernel names its boots, crates are not synced: their bytes are in
//! the CAS, and after a restart every crate is compared with it again.
//!
//! A gate compares every byte with the CAS tree manifest. A dev run may accept
//! a crate through [`crate::crate_stat`] instead.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

use serde_json::{Value, json};
use xqua_cas::{
    Cas, RootConfirm, TreeHash, canonical_json,
    hash::{blob_key, hash, hex_encode, hex_trunc},
};
use xqua_eco_rust::{build_manifest::check_name, ids::package_key, lock::LockPackage};
use xqua_fetch::LockedTree;
use xqua_home::Home;
use xqua_os::{Error, FileMode, Host, LockHandle, LockMode, Result, lock_with, try_lock_with};

use crate::{
    Note, Purpose, VendorVerify, crate_gc,
    crate_stat::{self, CrateStats, Record, Validity},
    trash, vendor,
    vendor::{DIR_MODE, Durability, FILE_MODE, step},
};

/// The marker file name beside the package directory.
pub(crate) const CRATE_MARKER: &str = ".xqua-crate.json";
const MARKER_VERSION: u64 = 1;
/// How often a run starts over before it gives up.
pub const CRATE_ROUNDS: usize = 3;
/// Threads that write or check crates: `min(8, available_parallelism)`.
const MAX_WORKERS: usize = 8;

/// Names the home whose rank 16 lock a parent `xqua` holds while this process
/// runs. Never part of a key.
pub const CRATES_HELD_ENV: &str = "XQUA_CRATES_HELD";

/// The value of [`CRATES_HELD_ENV`] for the home of this [`crates_root`].
pub fn crates_held_value(host: &Host<'_>, crates_root: &Path) -> String {
    let root = host
        .fs
        .canonicalize(crates_root)
        .unwrap_or_else(|_| crates_root.to_path_buf());
    let root = xqua_os::simplify_windows_verbatim(root);
    hex_trunc(
        &hash("xqua/crates-held/v1", &[root.to_string_lossy().as_bytes()]),
        16,
    )
}

/// The directory that holds every crate directory of a home.
pub fn crates_root(home: &Home) -> PathBuf {
    home.path("build/vendor/c")
}

pub(crate) fn crates_lock_path(home: &Home) -> PathBuf {
    home.path("build/vendor/crates.lock")
}

/// The identity of one registry crate: 32 lowercase hex.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CrateId(String);

impl CrateId {
    fn derive(source: &str, name: &str, version: &str, checksum: &str, tree: &str) -> Self {
        let key = package_key(source, name, version, checksum);
        CrateId(hex_trunc(
            &hash("xqua/vendor-crate/v1", &[key.as_bytes(), tree.as_bytes()]),
            16,
        ))
    }

    /// The id as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// True when `name` has the form of a crate id.
pub(crate) fn is_id(name: &str) -> bool {
    name.len() == 32 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// One crate of a lock and where its sources are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrateDir {
    /// The crate id.
    pub id: CrateId,
    /// `<crates root>/<id>/<name>-<version>`.
    pub pkg_dir: PathBuf,
    /// The CAS tree with the content.
    pub tree: TreeHash,
    name: String,
    version: String,
    source: String,
    checksum: String,
}

impl CrateDir {
    fn new(root: &Path, tree: &LockedTree) -> Self {
        let id = CrateId::derive(
            &tree.source,
            &tree.name,
            &tree.version,
            &tree.checksum,
            tree.tree.as_str(),
        );
        CrateDir {
            pkg_dir: root
                .join(&id.0)
                .join(format!("{}-{}", tree.name, tree.version)),
            id,
            tree: tree.tree.clone(),
            name: tree.name.clone(),
            version: tree.version.clone(),
            source: tree.source.clone(),
            checksum: tree.checksum.clone(),
        }
    }

    /// `<name>-<version>`.
    pub fn pkg_name(&self) -> String {
        format!("{}-{}", self.name, self.version)
    }

    /// `<crates root>/<id>`.
    pub fn top(&self) -> &Path {
        self.pkg_dir.parent().unwrap_or(&self.pkg_dir)
    }

    fn marker(&self, bytes: u64) -> Result<Vec<u8>> {
        canonical_json(&json!({
            "v": MARKER_VERSION,
            "crate_id": self.id.as_str(),
            "name": self.name,
            "version": self.version,
            "source": self.source,
            "checksum": self.checksum,
            "tree": self.tree.as_str(),
            "bytes": bytes,
        }))
    }
}

/// What a crate marker says, if it is one that xqua wrote for `id`.
pub(crate) struct MarkerFacts {
    pub(crate) tree: String,
    pub(crate) bytes: u64,
}

/// Read the marker of `<crates root>/<id>`. `None` when it is missing, or its
/// fields do not give that id.
pub(crate) fn read_marker(host: &Host<'_>, top: &Path, id: &str) -> Option<MarkerFacts> {
    let value: Value = serde_json::from_slice(&host.fs.read(&top.join(CRATE_MARKER)).ok()?).ok()?;
    let text = |name: &str| value.get(name).and_then(Value::as_str);
    let tree = text("tree")?;
    let derived = CrateId::derive(
        text("source")?,
        text("name")?,
        text("version")?,
        text("checksum")?,
        tree,
    );
    (derived.0 == id).then(|| MarkerFacts {
        tree: tree.to_string(),
        bytes: value.get("bytes").and_then(Value::as_u64).unwrap_or(0),
    })
}

/// The crate directories of one lock.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrateSet {
    root: PathBuf,
    /// By `(name, version, source, checksum)`.
    crates: BTreeMap<(String, String, String, String), CrateDir>,
}

impl CrateSet {
    /// The crates of `trees` below `root` (see [`crates_root`]). Refuses a name or
    /// version that is not a plain file name, because it is part of a path.
    pub fn new(root: PathBuf, trees: &[LockedTree]) -> Result<Self> {
        let mut crates = BTreeMap::new();
        for tree in trees {
            let lock = Path::new("Cargo.lock");
            check_name(lock, "package", &tree.name)?;
            check_name(lock, "version of a package", &tree.version)?;
            crates.insert(
                (
                    tree.name.clone(),
                    tree.version.clone(),
                    tree.source.clone(),
                    tree.checksum.clone(),
                ),
                CrateDir::new(&root, tree),
            );
        }
        Ok(CrateSet { root, crates })
    }

    /// The directory that holds every crate directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The crate of one lock entry. Two sources of the same name and version
    /// are different crates.
    pub fn get(
        &self,
        name: &str,
        version: &str,
        source: &str,
        checksum: &str,
    ) -> Option<&CrateDir> {
        self.crates.get(&(
            name.to_string(),
            version.to_string(),
            source.to_string(),
            checksum.to_string(),
        ))
    }

    /// The crate of one registry package of the lock.
    pub fn of_package(&self, package: &LockPackage) -> Result<&CrateDir> {
        let version = package.version.to_string();
        self.get(
            &package.name,
            &version,
            &xqua_fetch::source_wire(package),
            package.checksum.as_deref().unwrap_or(""),
        )
        .ok_or_else(|| {
            Error::operational(
                "conformance.sources_missing",
                format!("{} {version} is not fetched; run xqua fetch", package.name),
            )
        })
    }

    /// The crate of one locked tree.
    pub(crate) fn of_tree(&self, tree: &LockedTree) -> Option<&CrateDir> {
        self.get(&tree.name, &tree.version, &tree.source, &tree.checksum)
    }

    /// Every crate.
    pub fn iter(&self) -> impl Iterator<Item = &CrateDir> {
        self.crates.values()
    }

    /// The digest over sorted `(crate_id, tree)`.
    fn files_digest(&self) -> String {
        let sorted: BTreeMap<&str, &str> = self
            .iter()
            .map(|krate| (krate.id.as_str(), krate.tree.as_str()))
            .collect();
        let fields: Vec<&[u8]> = sorted
            .iter()
            .flat_map(|(id, tree)| [id.as_bytes(), tree.as_bytes()])
            .collect();
        hex_encode(&hash("xqua/vendor-crates/v1", &fields))
    }
}

/// Rank 16 held shared: no crate directory is repaired while it lives.
pub struct CratesGuard {
    _lock: Box<dyn LockHandle>,
}

/// Take rank 16 shared. The first lock of a run, before the store turnstile.
pub fn enter_crates(host: &Host<'_>, home: &Home) -> Result<CratesGuard> {
    let home = home.renew_lock_deadline(host.clock.mono_ns());
    let lock = lock_with(
        host.fs,
        &crates_lock_path(&home),
        LockMode::Shared,
        home.lock_deadline_ns(),
        host.clock,
    )?;
    Ok(CratesGuard { _lock: lock })
}

/// Which vendor phase is reporting progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VendorPhase {
    /// Full file-hash verification against the store.
    Verifying,
    /// Fresh staging materialization.
    Materializing,
}

/// Progress snapshot emitted during vendor verification or materialization.
#[derive(Clone, Copy, Debug)]
pub struct VendorProgress<'a> {
    /// Verification or materialization phase.
    pub phase: VendorPhase,
    /// Units completed so far (files for verifying, crates for materializing).
    pub done: usize,
    /// Total units in this phase.
    pub total: usize,
    /// `"<name>-<version>"` during `Materializing`, `None` for start/finish or `Verifying`.
    pub crate_label: Option<&'a str>,
    /// Elapsed milliseconds since this phase began.
    pub elapsed_ms: u64,
    /// True on the final summary event for this phase.
    pub finished: bool,
}

type VendorProgressCb<'a> = &'a (dyn Fn(VendorProgress<'_>) + Send + Sync);

fn elapsed_ms(host: &Host<'_>, start_ns: u64) -> u64 {
    host.clock.mono_ns().saturating_sub(start_ns) / 1_000_000
}

/// One verified crate: where it is and the tuples from just before the check.
struct Held {
    top: PathBuf,
    stats: CrateStats,
    /// Every change time was outside the clock window, so a later edit shows.
    settled: bool,
}

/// The verified crates of one lock, with their locks. Dropping it releases
/// them.
pub struct CrateHold {
    crates: BTreeMap<CrateId, Held>,
    files_digest: String,
    bytes: u64,
    verify_ms: u64,
    verify: VendorVerify,
    // Fields drop in this order: rank 21, then rank 16.
    _set: Box<dyn LockHandle>,
    _crates: CratesGuard,
}

/// What [`hold_crates`] found.
pub enum HoldOutcome {
    /// Every crate is verified and held.
    Held(CrateHold, RootConfirm),
    /// These crates are damaged. Every lock is released; the caller releases
    /// its own, calls [`repair_crates`], and starts again.
    NeedsRepair(Vec<CrateId>),
}

impl CrateHold {
    /// The digest over the crate ids and trees of the lock.
    pub fn files_digest(&self) -> &str {
        &self.files_digest
    }

    /// Summed file bytes of the verified crates.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Wall milliseconds the verification took.
    pub fn verify_ms(&self) -> u64 {
        self.verify_ms
    }

    /// `Stat` only when every crate passed by stat.
    pub fn verify(&self) -> VendorVerify {
        self.verify
    }

    /// True when nothing in the crate directory changed since just before it
    /// was verified.
    pub fn unchanged(&self, id: &CrateId) -> bool {
        self.crates.get(id).is_some_and(|held| {
            held.settled && crate_stat::walk(&held.top).as_ref() == Some(&held.stats)
        })
    }

    /// Record this use for eviction.
    pub fn finish(&self, host: &Host<'_>, home: &Home, vendor_id: &str) -> Result<()> {
        vendor::touch_used(host, home, vendor_id, dirs_bytes(host, home, vendor_id))
    }
}

/// The bytes `used/<vendor_id>` records: those of the cargo directory source,
/// 0 without one. `c/` is measured on its own.
fn dirs_bytes(host: &Host<'_>, home: &Home, vendor_id: &str) -> u64 {
    if host.fs.metadata(&vendor::dir(home, vendor_id)).is_err() {
        return 0;
    }
    vendor::marker_bytes(host, home, vendor_id).unwrap_or(0)
}

/// Run `f` over `items` on at most [`MAX_WORKERS`] threads, in item order.
/// `None` when a thread cannot be started or panics.
pub(crate) fn pooled<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Option<Vec<R>> {
    if items.is_empty() {
        return Some(Vec::new());
    }
    let workers = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .clamp(1, MAX_WORKERS)
        .min(items.len());
    let next = AtomicUsize::new(0);
    let mut out: Vec<(usize, R)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                std::thread::Builder::new().spawn_scoped(scope, || {
                    let mut part = Vec::new();
                    loop {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        let Some(item) = items.get(index) else {
                            return part;
                        };
                        part.push((index, f(item)));
                    }
                })
            })
            .collect();
        let mut out = Some(Vec::with_capacity(items.len()));
        for handle in handles {
            let part = handle.ok().and_then(|handle| handle.join().ok());
            match (&mut out, part) {
                (Some(out), Some(part)) => out.extend(part),
                _ => out = None,
            }
        }
        out
    })?;
    out.sort_by_key(|(index, _)| *index);
    Some(out.into_iter().map(|(_, value)| value).collect())
}

fn worker_failed() -> Error {
    Error::invariant(
        "vendor.worker",
        "a thread that writes or checks crates failed",
    )
}

/// Compare one crate directory with its CAS tree: the exact set of files and
/// directories, every byte, every mode, and the marker. Returns the tuples
/// from before the comparison, or `None` when anything differs.
fn verify_crate(
    host: &Host<'_>,
    cas: &Cas<'_>,
    krate: &CrateDir,
    on_file: &(dyn Fn() + Sync),
) -> Result<Option<CrateStats>> {
    let entries = vendor::tree_entries(cas, &krate.tree)?;
    let top = krate.top();
    let Some(stats) = crate_stat::walk(top) else {
        return Ok(None);
    };
    let package = krate.pkg_name();
    let mut files: BTreeMap<String, &vendor::TreeEntry> = BTreeMap::new();
    let mut dirs: BTreeSet<String> = BTreeSet::from([package.clone()]);
    for entry in &entries {
        let mut parent = package.clone();
        for component in &entry.components[..entry.components.len().saturating_sub(1)] {
            parent = format!("{parent}/{component}");
            dirs.insert(parent.clone());
        }
        files.insert(format!("{package}/{}", entry.path), entry);
    }
    let same_files = stats.files().len() == files.len() + 1
        && stats
            .files()
            .iter()
            .all(|(rel, _)| rel == CRATE_MARKER || files.contains_key(rel));
    let same_dirs =
        stats.dirs().len() == dirs.len() && stats.dirs().iter().all(|(rel, _)| dirs.contains(rel));
    if !same_files || !same_dirs {
        return Ok(None);
    }
    let mode_is = |path: &Path, want: u32| match host.fs.file_mode(path) {
        Ok(mode) => mode.is_none_or(|mode| mode == want),
        Err(_) => false,
    };
    if !dirs.iter().all(|rel| mode_is(&top.join(rel), DIR_MODE)) {
        return Ok(None);
    }
    let mut bytes = 0u64;
    for (rel, entry) in &files {
        let path = top.join(rel);
        let Ok(data) = host.fs.read(&path) else {
            return Ok(None);
        };
        if blob_key(&data) != entry.blob.as_str() || !mode_is(&path, entry.mode()) {
            return Ok(None);
        }
        bytes += data.len() as u64;
        on_file();
    }
    let marker = top.join(CRATE_MARKER);
    let good =
        host.fs.read(&marker).ok() == Some(krate.marker(bytes)?) && mode_is(&marker, FILE_MODE);
    Ok(good.then_some(stats))
}

/// Verify the crates of `inputs`, writing the missing ones, and hold them.
/// Takes and releases rank 20, then takes rank 21 shared.
#[allow(clippy::too_many_arguments)]
pub fn hold_crates(
    guard: CratesGuard,
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    inputs: &crate::PlanInputs,
    purpose: Purpose,
    notes: &mut Vec<Note>,
    on_progress: Option<VendorProgressCb<'_>>,
) -> Result<HoldOutcome> {
    // The boot id differs from one boot to the next, so inside a test suite it
    // is not read. Every crate is then synced and compared, as without one.
    let boot = if xqua_os::in_suite() {
        None
    } else {
        xqua_os::boot_id()
    };
    hold_set(
        guard,
        host,
        home,
        cas,
        (&inputs.vendor_id, &inputs.trees, &inputs.crates),
        (purpose, Validity::in_boot(boot)),
        notes,
        on_progress,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn hold_set(
    guard: CratesGuard,
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    (vendor_id, trees, set): (&str, &[LockedTree], &CrateSet),
    (purpose, validity): (Purpose, Option<Validity>),
    notes: &mut Vec<Note>,
    on_progress: Option<VendorProgressCb<'_>>,
) -> Result<HoldOutcome> {
    let dev = purpose == Purpose::Dev;
    let root = vendor::root_id(vendor_id)?;
    let crates: Vec<&CrateDir> = set.iter().collect();
    let keys: Vec<String> = trees
        .iter()
        .map(|tree| tree.tree.as_str().to_string())
        .collect();
    for _round in 0..CRATE_ROUNDS {
        let home = home.renew_lock_deadline(host.clock.mono_ns());
        // `used/` before the root, so the collector finds the set of a run
        // that was killed.
        if host
            .fs
            .metadata(&vendor::used_path(&home, vendor_id))
            .is_err()
        {
            vendor::touch_used(host, &home, vendor_id, dirs_bytes(host, &home, vendor_id))?;
        }
        let confirm = if keys.is_empty() {
            RootConfirm::empty()
        } else {
            cas.retain_deferred(&root, &keys)
                .map_err(vendor::map_retain_err)?
        };
        step(host, "after_retain")?;
        let set_lock = lock_with(
            host.fs,
            &crate::vendor_lock_path(&home, vendor_id),
            LockMode::Shared,
            home.lock_deadline_ns(),
            host.clock,
        )?;
        // The collector removes this root only while it holds rank 21
        // exclusive, and it never removes a crate whose tree has a root.
        if !keys.is_empty() && !cas.root_exists(&root)? {
            drop(set_lock);
            continue;
        }
        let started = host.clock.mono_ns();
        let mut records = validity
            .filter(|_| dev)
            .map(|validity| crate_stat::load(&home, vendor_id, validity));
        let mut rewrite = false;
        if let (Some(records), Some(validity)) = (&mut records, validity) {
            rewrite = crates
                .iter()
                .any(|krate| !records.crates.contains_key(krate.id.as_str()));
            if rewrite {
                let other = crate_stat::load_latest_other(&home, vendor_id, validity);
                for (id, record) in other.crates {
                    records.crates.entry(id).or_insert(record);
                }
            }
        }
        let mut held: BTreeMap<CrateId, Held> = BTreeMap::new();
        if let Some(records) = &records
            && let Some(live) = pooled(&crates, |krate| {
                records.crates.get(krate.id.as_str())?.matches(krate.top())
            })
        {
            for (krate, stats) in crates.iter().zip(live) {
                if let Some(stats) = stats {
                    let top = krate.top().to_path_buf();
                    held.insert(
                        krate.id.clone(),
                        Held {
                            top,
                            stats,
                            settled: true,
                        },
                    );
                }
            }
        }
        let check: Vec<&CrateDir> = crates
            .iter()
            .filter(|krate| !held.contains_key(&krate.id))
            .copied()
            .collect();
        let verify = if check.is_empty() && dev {
            VendorVerify::Stat
        } else {
            VendorVerify::Full
        };
        if !check.is_empty() {
            let durability = Validity::durability(validity);
            publish_missing(
                host,
                &home,
                cas,
                (vendor_id, &check),
                durability,
                notes,
                on_progress,
            )?;
            // One wait for the whole batch, before the check, so the tuples
            // below are final and one full read serves the stat cache, too.
            let clock = crate_stat::settle(&home, &check);
            let verified = verify_all(host, cas, &check, on_progress)?;
            let mut bad = Vec::new();
            for (krate, stats) in check.iter().zip(verified) {
                let Some(stats) = stats else {
                    bad.push(krate.id.clone());
                    continue;
                };
                let settled = clock.is_some_and(|clock| stats.settled(&clock));
                if let Some(records) = &mut records {
                    rewrite = true;
                    match clock {
                        Some(clock) if stats.trusted(&clock) => records.crates.insert(
                            krate.id.as_str().to_string(),
                            Record::new(stats.clone(), &clock),
                        ),
                        _ => records.crates.remove(krate.id.as_str()),
                    };
                }
                held.insert(
                    krate.id.clone(),
                    Held {
                        top: krate.top().to_path_buf(),
                        stats,
                        settled,
                    },
                );
            }
            if !bad.is_empty() {
                return Ok(HoldOutcome::NeedsRepair(bad));
            }
        }
        if let Some(mut records) = records.filter(|_| rewrite) {
            records
                .crates
                .retain(|id, _| crates.iter().any(|krate| krate.id.as_str() == id));
            crate_stat::store(&home, vendor_id, &records);
        }
        let bytes = held
            .values()
            .flat_map(|held| held.stats.files())
            .filter(|(rel, _)| rel != CRATE_MARKER)
            .map(|(_, tuple)| tuple.0)
            .sum();
        return Ok(HoldOutcome::Held(
            CrateHold {
                crates: held,
                files_digest: set.files_digest(),
                bytes,
                verify_ms: elapsed_ms(host, started),
                verify,
                _set: set_lock,
                _crates: guard,
            },
            confirm,
        ));
    }
    Err(crates_contended(vendor_id))
}

/// The error when the crates of a lock do not settle.
pub fn crates_contended(vendor_id: &str) -> Error {
    Error::operational(
        "vendor.contended",
        format!("the crates of lock {vendor_id} did not settle in {CRATE_ROUNDS} rounds"),
    )
}

fn verify_all(
    host: &Host<'_>,
    cas: &Cas<'_>,
    check: &[&CrateDir],
    on_progress: Option<VendorProgressCb<'_>>,
) -> Result<Vec<Option<CrateStats>>> {
    let started = host.clock.mono_ns();
    let total: usize = check
        .iter()
        .map(|krate| crate_stat::file_count(krate.top()).saturating_sub(1))
        .sum();
    let done = AtomicUsize::new(0);
    let report = |n: usize, finished: bool| {
        if let Some(cb) = on_progress {
            cb(VendorProgress {
                phase: VendorPhase::Verifying,
                done: n,
                total,
                crate_label: None,
                elapsed_ms: elapsed_ms(host, started),
                finished,
            });
        }
    };
    let on_file = || {
        let n = done.fetch_add(1, Ordering::Relaxed) + 1;
        if n.is_multiple_of(64) || n == total {
            report(n, false);
        }
    };
    let verified = pooled(check, |krate| verify_crate(host, cas, krate, &on_file))
        .ok_or_else(worker_failed)?;
    if total > 0 {
        report(total, true);
    }
    verified.into_iter().collect()
}

/// Write every crate of `check` that has no directory yet, at most
/// [`MAX_WORKERS`] at once.
fn publish_missing(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    (vendor_id, check): (&str, &[&CrateDir]),
    durability: Durability,
    notes: &mut Vec<Note>,
    on_progress: Option<VendorProgressCb<'_>>,
) -> Result<()> {
    let absent: Vec<&CrateDir> = check
        .iter()
        .filter(|krate| host.fs.metadata(krate.top()).is_err())
        .copied()
        .collect();
    if absent.is_empty() {
        return Ok(());
    }
    // The journal tells of the run before its first crate, also when no fsync
    // below would see to that.
    host.barrier()?;
    crate_gc::forget_measure(host, home);
    let started = host.clock.mono_ns();
    let report = |done: usize, label: Option<&str>, finished: bool| {
        if let Some(cb) = on_progress {
            cb(VendorProgress {
                phase: VendorPhase::Materializing,
                done,
                total: absent.len(),
                crate_label: label,
                elapsed_ms: elapsed_ms(host, started),
                finished,
            });
        }
    };
    report(0, None, false);
    let done = AtomicUsize::new(0);
    let stopped = AtomicBool::new(false);
    let written = pooled(&absent, |krate| {
        if stopped.load(Ordering::Relaxed) {
            return Ok(0);
        }
        let bytes = publish(host, home, cas, krate, durability);
        if bytes.is_ok() {
            let done = done.fetch_add(1, Ordering::Relaxed) + 1;
            report(done, Some(&krate.pkg_name()), false);
        } else {
            stopped.store(true, Ordering::Relaxed);
        }
        bytes
    })
    .ok_or_else(worker_failed)?;
    let mut bytes = 0u64;
    for one in written {
        bytes += one?;
    }
    for dir in [home.path("build/vendor/staging"), crates_root(home)] {
        durability
            .sync_dir(host, &dir)
            .map_err(|e| Error::from_io("vendor.write", e))?;
    }
    step(host, "parents_sync")?;
    report(absent.len(), None, true);
    notes.push(Note {
        kind: "vendor.materialized",
        data: json!({
            "vendor_id": vendor_id,
            "bytes": bytes,
            "packages": absent.len(),
        }),
    });
    Ok(())
}

/// Stage one crate and rename it into place, synced if asked. When another
/// run was faster, its copy stays and this one is deleted; the caller verifies
/// whatever is there.
pub(crate) fn publish(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    krate: &CrateDir,
    durability: Durability,
) -> Result<u64> {
    let fs = host.fs;
    let io = |e: std::io::Error| Error::from_io("vendor.write", e);
    // Shorter than the final path, so a path that fits there fits here.
    let stage = home.path("build/vendor/staging").join(format!(
        "{}{}",
        crate_gc::STAGE_PREFIX,
        xqua_os::random_16_hex().map_err(io)?
    ));
    fs.create_dir_all(&stage).map_err(io)?;
    fs.set_file_mode(&stage, 0o700).map_err(io)?;
    let mut dirs = BTreeSet::new();
    let mut bytes = 0u64;
    vendor::write_package(
        host,
        cas,
        &krate.tree,
        &stage.join(krate.pkg_name()),
        durability,
        &mut dirs,
        |_, data| bytes += data.len() as u64,
    )?;
    vendor::seal_dirs(host, &dirs, durability)?;
    let marker = stage.join(CRATE_MARKER);
    fs.write_new(&marker, &krate.marker(bytes)?, FileMode::Private)
        .map_err(io)?;
    fs.set_file_mode(&marker, FILE_MODE).map_err(io)?;
    step(host, "marker")?;
    durability.sync_file(host, &marker).map_err(io)?;
    step(host, "marker_sync")?;
    fs.set_file_mode(&stage, DIR_MODE).map_err(io)?;
    durability.sync_dir(host, &stage).map_err(io)?;
    step(host, "staging_sync")?;
    fs.create_dir_all(&crates_root(home)).map_err(io)?;
    if let Err(error) = fs.rename(&stage, krate.top()) {
        if fs.metadata(krate.top()).is_err() {
            return Err(io(error));
        }
        trash::remove_tree(&stage);
    }
    step(host, "rename")?;
    Ok(bytes)
}

/// Remove the crates of `ids` that are really damaged; the next
/// [`hold_crates`] writes them again. The caller holds no lock.
pub fn repair_crates(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    set: &CrateSet,
    ids: &[CrateId],
) -> Result<Vec<Note>> {
    let held = std::env::var(CRATES_HELD_ENV).ok();
    repair_inner(host, home, cas, set, ids, held.as_deref())
}

pub(crate) fn repair_inner(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    set: &CrateSet,
    ids: &[CrateId],
    held_by_parent: Option<&str>,
) -> Result<Vec<Note>> {
    let damaged: Vec<&CrateDir> = set.iter().filter(|krate| ids.contains(&krate.id)).collect();
    let path = crates_lock_path(home);
    let lock = match try_lock_with(host.fs, &path, LockMode::Exclusive)? {
        Some(lock) => lock,
        // The parent waits for this process, so waiting here never ends.
        None if held_by_parent == Some(crates_held_value(host, &crates_root(home)).as_str()) => {
            let names: Vec<String> = damaged.iter().map(|krate| krate.pkg_name()).collect();
            return Err(Error::operational(
                "vendor.repair_nested",
                format!(
                    "the stored sources of {} are damaged and a parent xqua is using this home; run again after it ends",
                    names.join(", ")
                ),
            ));
        }
        None => {
            let home = home.renew_lock_deadline(host.clock.mono_ns());
            lock_with(
                host.fs,
                &path,
                LockMode::Exclusive,
                home.lock_deadline_ns(),
                host.clock,
            )?
        }
    };
    crate_gc::remove_staging(host, home)?;
    let mut notes = Vec::new();
    for krate in damaged {
        if host.fs.metadata(krate.top()).is_err()
            || verify_crate(host, cas, krate, &|| ())?.is_some()
        {
            continue;
        }
        crate_gc::forget_measure(host, home);
        trash::trash(
            host,
            home,
            krate.top(),
            &format!("crate-{}", krate.id.as_str()),
        )?;
        notes.push(Note {
            kind: "vendor.repaired",
            data: json!({"crate_id": krate.id.as_str(), "package": krate.pkg_name()}),
        });
    }
    drop(lock);
    Ok(notes)
}

/// [`enter_crates`] and [`hold_crates`] for a caller without a lock of its own
/// in between, repairing damaged crates.
pub fn hold_crates_repairing(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    inputs: &crate::PlanInputs,
    purpose: Purpose,
    notes: &mut Vec<Note>,
) -> Result<CrateHold> {
    for _round in 0..CRATE_ROUNDS {
        let guard = enter_crates(host, home)?;
        match hold_crates(guard, host, home, cas, inputs, purpose, notes, None)? {
            HoldOutcome::Held(hold, confirm) => {
                confirm.join()?;
                return Ok(hold);
            }
            HoldOutcome::NeedsRepair(ids) => {
                notes.extend(repair_crates(host, home, cas, &inputs.crates, &ids)?);
            }
        }
    }
    Err(crates_contended(&inputs.vendor_id))
}
