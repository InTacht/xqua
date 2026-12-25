//! Dev-only cache of registry plan inputs.
//!
//! ```text
//! <home>/build/engine/plancache/p3-<vendor>-<lock>-<target>-<cfgs>.json
//! ```
//!
//! Keyed by the vendor id, the BLAKE3 of `Cargo.lock`, the target, and the
//! cfg digest. A registry manifest is a function of its verified crate tree,
//! so nothing on disk is checked again. Workspace and member manifests are
//! never stored. A gate run never reads or writes this cache. A missing or
//! torn file is a miss. Writes are unsynced renames.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use xqua_cas::hash::{hash, hex_encode};
use xqua_eco_rust::{CargoLock, build_manifest::BuildManifest, cfg::Cfg, manifest};
use xqua_fetch::LockedTree;
use xqua_home::Home;
use xqua_os::{Host, replace_unsynced};

use crate::{BridgeContext, CrateSet, vendor_id};

const VERSION: u32 = 3;

/// Parsed registry inputs reused by [`crate::plan_inputs_with`].
pub struct PlanReuse {
    /// Parsed `Cargo.lock`.
    pub lock: CargoLock,
    /// Locked registry trees.
    pub trees: Vec<LockedTree>,
}

/// One dev plan-cache hit. Manifests are selected by `cfgs_digest`.
pub struct PlanCacheHit {
    /// Parsed `Cargo.lock`.
    pub lock: CargoLock,
    /// Locked registry trees.
    pub trees: Vec<LockedTree>,
    /// Vendored registry manifests, keyed `name-version`, by cfg digest.
    pub manifests: BTreeMap<String, BTreeMap<String, BuildManifest>>,
}

#[derive(Serialize, Deserialize)]
struct TreeSnap {
    name: String,
    version: String,
    source: String,
    checksum: String,
    crate_id: String,
    tree: String,
}

#[derive(Serialize, Deserialize)]
struct FileSnap {
    v: u32,
    vendor_id: String,
    lock_blake3: String,
    target: String,
    cfgs_digest: String,
    crates_root: PathBuf,
    lock: Value,
    trees: Vec<TreeSnap>,
    manifests: BTreeMap<String, BuildManifest>,
}

fn dir(home: &Home) -> PathBuf {
    home.path("build/engine/plancache")
}

/// 64 hex BLAKE3 of the exact `Cargo.lock` bytes.
pub fn lock_blake3(bytes: &[u8]) -> String {
    hex_encode(&hash("xqua/plan-lock/v1", &[bytes]))
}

/// 64 hex over the cfg list in order.
pub fn cfgs_digest(cfgs: &[Cfg]) -> String {
    let mut text = String::new();
    for cfg in cfgs {
        text.push_str(&cfg.to_string());
        text.push('\n');
    }
    hex_encode(&hash("xqua/cfgs/v1", &[text.as_bytes()]))
}

fn file_name(vendor_id: &str, lock_blake3: &str, target: &str, cfgs_digest: &str) -> String {
    format!("p{VERSION}-{vendor_id}-{lock_blake3}-{target}-{cfgs_digest}.json")
}

/// The trees of one file, when each still gives the crate id it was stored with.
fn trees_from(snaps: Vec<TreeSnap>, crates_root: &Path) -> Option<Vec<LockedTree>> {
    let ids: Vec<String> = snaps.iter().map(|snap| snap.crate_id.clone()).collect();
    let trees: Vec<LockedTree> = snaps
        .into_iter()
        .map(|snap| {
            Some(LockedTree {
                name: snap.name,
                version: snap.version,
                source: snap.source,
                checksum: snap.checksum,
                tree: xqua_cas::TreeHash::parse(snap.tree).ok()?,
            })
        })
        .collect::<Option<_>>()?;
    let crates = CrateSet::new(crates_root.to_path_buf(), &trees).ok()?;
    let same = trees.iter().zip(&ids).all(|(tree, id)| {
        crates
            .of_tree(tree)
            .is_some_and(|krate| krate.id.as_str() == id)
    });
    same.then_some(trees)
}

/// Read every fresh cache file for this lock and the host target. `None` on a miss.
pub fn load(host: &Host<'_>, home: &Home, ctx: &BridgeContext) -> Option<PlanCacheHit> {
    load_for_target(host, home, ctx, xqua_eco_rust::HOST_TRIPLE)
}

/// Read every fresh cache file for this lock and `target`. `None` on a miss.
pub fn load_for_target(
    host: &Host<'_>,
    home: &Home,
    ctx: &BridgeContext,
    target: &str,
) -> Option<PlanCacheHit> {
    let cwd = ctx.root.join(ctx.cwd_rel.as_str());
    load_for_target_at(host, home, &cwd, target)
}

/// Read every fresh cache file for this lock and `target`, discovering the
/// workspace root starting from `start`. `None` on a miss.
pub fn load_for_target_at(
    host: &Host<'_>,
    home: &Home,
    start: &Path,
    target: &str,
) -> Option<PlanCacheHit> {
    let (workspace_root, _) = manifest::discover_root(host, Some(start)).ok()?;
    let lock_bytes = host.fs.read(&workspace_root.join("Cargo.lock")).ok()?;
    let vendor = vendor_id(&lock_bytes);
    let digest = lock_blake3(&lock_bytes);
    let cache_dir = dir(home);
    let crates_root = crate::crates_root(home);
    let prefix = format!("p{VERSION}-{vendor}-{digest}-{target}-");
    let mut lock = None;
    let mut trees = None;
    let mut manifests = BTreeMap::new();
    let entries = std::fs::read_dir(&cache_dir).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.starts_with(&prefix) || !name.ends_with(".json") {
            continue;
        }
        let bytes = std::fs::read(entry.path()).ok()?;
        let file: FileSnap = serde_json::from_slice(&bytes).ok()?;
        if file.v != VERSION
            || file.vendor_id != vendor
            || file.lock_blake3 != digest
            || file.target != target
            || file.crates_root != crates_root
        {
            continue;
        }
        let parsed = xqua_eco_rust::lock::from_cache_value(file.lock)?;
        let parsed_trees = trees_from(file.trees, &crates_root)?;
        if let Some(existing) = &lock
            && existing != &parsed
        {
            return None;
        }
        lock = Some(parsed);
        trees = Some(parsed_trees);
        manifests.insert(file.cfgs_digest, file.manifests);
    }
    Some(PlanCacheHit {
        lock: lock?,
        trees: trees?,
        manifests,
    })
}

/// The registry inputs written into one dev plan-cache file.
pub struct PlanCacheStore<'a> {
    /// The per-crate directories of the lock.
    pub crates: &'a CrateSet,
    /// Vendor id.
    pub vendor_id: &'a str,
    /// Exact `Cargo.lock` bytes.
    pub lock_bytes: &'a [u8],
    /// Target triple.
    pub target: &'a str,
    /// Digest of the cfg list.
    pub cfgs_digest: &'a str,
    /// Parsed lock.
    pub lock: &'a CargoLock,
    /// Locked registry trees.
    pub trees: &'a [LockedTree],
    /// Vendored registry manifests, keyed `name-version`.
    pub manifests: &'a BTreeMap<String, BuildManifest>,
}

/// Write one cache file. Any I/O error writes nothing.
pub fn store(host: &Host<'_>, home: &Home, cached: &PlanCacheStore<'_>) {
    let cache_dir = dir(home);
    if std::fs::create_dir_all(&cache_dir).is_err() {
        return;
    }
    let digest = lock_blake3(cached.lock_bytes);
    let snap = FileSnap {
        v: VERSION,
        vendor_id: cached.vendor_id.to_string(),
        lock_blake3: digest.clone(),
        target: cached.target.to_string(),
        cfgs_digest: cached.cfgs_digest.to_string(),
        crates_root: cached.crates.root().to_path_buf(),
        lock: xqua_eco_rust::lock::cache_value(cached.lock),
        trees: cached
            .trees
            .iter()
            .filter_map(|tree| {
                Some(TreeSnap {
                    name: tree.name.clone(),
                    version: tree.version.clone(),
                    source: tree.source.clone(),
                    checksum: tree.checksum.clone(),
                    crate_id: cached.crates.of_tree(tree)?.id.as_str().to_string(),
                    tree: tree.tree.as_str().to_string(),
                })
            })
            .collect(),
        manifests: cached.manifests.clone(),
    };
    let Ok(body) = serde_json::to_vec(&snap) else {
        return;
    };
    let path = cache_dir.join(file_name(
        cached.vendor_id,
        &digest,
        cached.target,
        cached.cfgs_digest,
    ));
    let _ = replace_unsynced(host.raw_fs(), &home.cas_tmp(), &path, &body);
}
