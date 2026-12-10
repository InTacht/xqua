//! Immutable content-addressed loop pack store under `<home>/loops/`.
//!
//! Enforces ranked locks (`33` store lock, `34` 2-hex pack shard lock),
//! Windows-safe read-only staging and atomic directory rename, crash-orphan
//! sweeping, `index.json` crash reconciliation, and full `PackManifest`
//! re-derivation on verify/install/sync.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use xqua_home::Home;
use xqua_os::{Error, FileMode, Host, LockMode, Result, atomic_write, lock_with};

use crate::{
    budget::check_pack_budgets,
    model::{
        BudgetOverrides, IndexPackEntry, InstallReport, ListPackItem, ListReport, LoopsIndex,
        MAX_DIR_DEPTH, MAX_INDEX_BYTES, PackHash, PackManifest, PackName, RelPosixPath,
        VerifyPackResult, VerifyReport,
    },
    pack::{
        LoadedPack, compute_pack_sha256, load_source_pack, sha256_hex, validate_and_build_pack,
    },
    workspace_cfg::{load_workspace_loops_config, pin_workspace_pack, resolve_workspace_root},
};

/// Request for `xqua loops install`.
#[derive(Clone, Debug)]
pub struct InstallRequest {
    pub source_path: PathBuf,
    pub name_override: Option<String>,
    pub workspace: Option<PathBuf>,
    pub no_pin: bool,
}

/// Request for `xqua loops verify`.
#[derive(Clone, Debug)]
pub struct VerifyRequest {
    pub target: Option<String>,
    pub workspace: Option<PathBuf>,
    pub all: bool,
}

pub(crate) fn packs_dir(home: &Home) -> PathBuf {
    home.path("loops/packs")
}

pub(crate) fn staging_dir(home: &Home) -> PathBuf {
    home.path("loops/staging")
}

pub(crate) fn locks_dir(home: &Home) -> PathBuf {
    home.path("loops/locks")
}

pub(crate) fn index_path(home: &Home) -> PathBuf {
    home.path("loops/index.json")
}

pub(crate) fn store_lock_path(home: &Home) -> PathBuf {
    home.path("loops/locks/store.lock")
}

pub(crate) fn shard_lock_path(home: &Home, hash: &PackHash) -> PathBuf {
    home.path(format!("loops/locks/{}.lock", hash.shard()))
}

pub(crate) fn ensure_loops_dirs(home: &Home, host: &Host<'_>) -> Result<()> {
    for dir in [packs_dir(home), staging_dir(home), locks_dir(home)] {
        host.fs
            .create_dir_all(&dir)
            .map_err(|e| Error::from_io("loops.io", e))?;
    }
    Ok(())
}

/// Sweep all leftover directories and `.part` files under `<home>/loops/staging/`.
/// Must only be called while holding rank `33` exclusively.
fn sweep_staging(home: &Home, host: &Host<'_>) -> Result<()> {
    let dir = staging_dir(home);
    let entries = match host.fs.read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(Error::from_io("loops.io", e)),
    };
    for entry in entries {
        let p = dir.join(&entry.name);
        if entry.is_dir {
            host.fs
                .remove_dir_all(&p)
                .map_err(|e| Error::from_io("loops.io", e))?;
        } else {
            let _ = host.fs.set_readonly(&p, false);
            host.fs
                .remove_file(&p)
                .map_err(|e| Error::from_io("loops.io", e))?;
        }
    }
    Ok(())
}

/// Read and strictly deserialize `<home>/loops/index.json` under rank `33`.
pub(crate) fn load_index(home: &Home, host: &Host<'_>) -> Result<LoopsIndex> {
    let path = index_path(home);
    if host
        .fs
        .is_symlink(&path)
        .map_err(|e| Error::from_io("loops.io", e))?
    {
        return Err(Error::invariant(
            "loops.store_corrupt",
            format!("{} must not be a symlink", path.display()),
        ));
    }
    let meta = match host.fs.metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(LoopsIndex::default()),
        Err(e) => return Err(Error::from_io("loops.io", e)),
    };
    if meta.is_dir {
        return Err(Error::invariant(
            "loops.store_corrupt",
            format!("{} is a directory, expected file", path.display()),
        ));
    }
    if meta.len > MAX_INDEX_BYTES {
        return Err(Error::invariant(
            "loops.store_corrupt",
            format!(
                "{} exceeds MAX_INDEX_BYTES ({MAX_INDEX_BYTES})",
                path.display()
            ),
        ));
    }
    let bytes = host
        .fs
        .read(&path)
        .map_err(|e| Error::from_io("loops.io", e))?;
    serde_json::from_slice::<LoopsIndex>(&bytes).map_err(|e| {
        Error::invariant(
            "loops.store_corrupt",
            format!("corrupt loops/index.json: {e}"),
        )
    })
}

/// Atomically persist `<home>/loops/index.json` staging `.part` in `loops/staging/`.
/// Must only be called while holding rank `33` exclusively.
fn save_index(home: &Home, host: &Host<'_>, index: &LoopsIndex) -> Result<()> {
    let bytes = xqua_cas::canonical_json(index)?;
    atomic_write(
        host.fs,
        &staging_dir(home),
        &index_path(home),
        &bytes,
        FileMode::Private,
    )
    .map_err(|e| Error::from_io("loops.io", e))
}

/// Install a local loop pack directory into `<home>/loops/packs/<sha256>/`,
/// update `index.json`, and (unless `--no-pin`) pin `[loops]` in `xqua.toml`.
pub fn install(home: &Home, host: &Host<'_>, req: &InstallRequest) -> Result<InstallReport> {
    let alias_override = match &req.name_override {
        Some(raw) => Some(PackName::parse(raw)?),
        None => None,
    };

    // L4: pre-validate and symlink-check workspace root & xqua.toml BEFORE taking store locks.
    let (pin_workspace_root, ws_budget_overrides) = if req.no_pin {
        (None, BudgetOverrides::default())
    } else {
        let ws = req.workspace.as_deref().ok_or_else(|| {
            Error::usage(
                "loops.config_invalid",
                "workspace path is required unless --no-pin is set",
            )
        })?;
        let root = resolve_workspace_root(host, ws)?;
        let ws_cfg = load_workspace_loops_config(host, &root)?;
        let overrides = ws_cfg.map(|c| c.budgets).unwrap_or_default();
        (Some(root), overrides)
    };

    // Step 1: Walk, validate, normalize, hash, and budget-check source pack in memory (0 locks).
    let pack = load_source_pack(host, &req.source_path)?;
    let effective_budgets = ws_budget_overrides.apply(pack.manifest.budgets);
    let violations = check_pack_budgets(&pack.files, &effective_budgets);
    if !violations.is_empty() {
        let paths: Vec<String> = violations
            .iter()
            .map(|v| {
                format!(
                    "{} ({}: {} > {} bytes)",
                    v.path,
                    v.category.as_str(),
                    v.actual_bytes,
                    v.budget_bytes
                )
            })
            .collect();
        return Err(Error::operational(
            "loops.budget_exceeded",
            format!("pack exceeds {} byte budget ceiling(s)", violations.len()),
        )
        .with_detail_list("violations", paths));
    }

    let hash = pack.manifest.sha256.clone();
    let alias = alias_override.unwrap_or_else(|| pack.manifest.name.clone());

    ensure_loops_dirs(home, host)?;

    // Step 2: Acquire rank 33 exclusive and sweep dead crash orphans under loops/staging/.
    let _store_guard = lock_with(
        host.fs,
        &store_lock_path(home),
        LockMode::Exclusive,
        home.lock_deadline_ns(),
        host.clock,
    )?;
    sweep_staging(home, host)?;

    // Step 3: Acquire rank 34 exclusive (strictly ascending 33 -> 34).
    let _shard_guard = lock_with(
        host.fs,
        &shard_lock_path(home, &hash),
        LockMode::Exclusive,
        home.lock_deadline_ns(),
        host.clock,
    )?;

    let pack_dir = packs_dir(home).join(hash.as_str());
    if host
        .fs
        .is_symlink(&pack_dir)
        .map_err(|e| Error::from_io("loops.io", e))?
    {
        return Err(Error::invariant(
            "loops.store_corrupt",
            format!("installed pack path {} is a symlink", pack_dir.display()),
        ));
    }

    let already_installed = match host.fs.metadata(&pack_dir) {
        Ok(_) => {
            // Existing pack must pass full re-derived verification; never overwrite tamper.
            let (check, _) = verify_pack_on_disk(
                home,
                host,
                &hash,
                Some(pack.manifest.name.as_str()),
                ws_budget_overrides,
            );
            if !check.integrity_ok {
                return Err(Error::invariant(
                    "loops.store_corrupt",
                    format!(
                        "existing installed pack {} failed integrity verification; refusing overwrite",
                        hash
                    ),
                ));
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            stage_and_publish_pack(home, host, &pack, &pack_dir)?;
            false
        }
        Err(e) => return Err(Error::from_io("loops.io", e)),
    };

    // Step 5: Reconcile/update index.json atomically via loops/staging/ (L4).
    let mut index = load_index(home, host)?;
    let installed_ms = index
        .packs
        .get(&hash)
        .map(|entry| entry.installed_ms)
        .unwrap_or_else(|| host.clock.wall_ms());
    index.packs.insert(
        hash.clone(),
        IndexPackEntry {
            name: pack.manifest.name.clone(),
            version: pack.manifest.version.clone(),
            sha256: hash.clone(),
            installed_ms,
            file_count: pack.files.len() as u32,
            total_bytes: pack.total_bytes,
        },
    );
    index.aliases.insert(alias.clone(), hash.clone());
    save_index(home, host, &index)?;

    // Step 6: Drop 34x and 33x before touching workspace xqua.toml.
    drop(_shard_guard);
    drop(_store_guard);

    // Step 7: Pin workspace xqua.toml unless --no-pin.
    let pinned_workspace = match pin_workspace_root {
        Some(root) => {
            let toml_path = pin_workspace_pack(host, &root, &alias, &hash)?;
            Some(toml_path.display().to_string())
        }
        None => None,
    };

    Ok(InstallReport {
        name: alias.as_str().to_string(),
        version: pack.manifest.version.clone(),
        sha256: hash.as_str().to_string(),
        already_installed,
        store_path: pack_dir.display().to_string(),
        pinned_workspace,
        counts: pack.counts(),
        total_bytes: pack.total_bytes,
    })
}

/// Stage pack files + `pack.json` under `loops/staging/<rand16>/` in Windows-safe order
/// (`write_new(Private)` -> `sync_file` -> `set_readonly(true)` on files only ->
/// `sync_dir` bottom-up -> failpoint -> atomic directory `rename` -> `sync_dir(packs)`).
fn stage_and_publish_pack(
    home: &Home,
    host: &Host<'_>,
    pack: &LoadedPack,
    pack_dir: &Path,
) -> Result<()> {
    let rand = xqua_os::random_16_hex().map_err(|e| Error::from_io("loops.io", e))?;
    let stage = staging_dir(home).join(&rand);
    let result = stage_and_publish_inner(home, host, pack, &stage, pack_dir);
    if result.is_err() {
        let _ = host.fs.remove_dir_all(&stage);
    }
    result
}

fn stage_and_publish_inner(
    home: &Home,
    host: &Host<'_>,
    pack: &LoadedPack,
    stage: &Path,
    pack_dir: &Path,
) -> Result<()> {
    let files_root = stage.join("files");
    host.fs
        .create_dir_all(&files_root)
        .map_err(|e| Error::from_io("loops.io", e))?;

    let mut staged_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    staged_dirs.insert(files_root.clone());

    for (rel, bytes) in &pack.files {
        let mut target = files_root.clone();
        let segs: Vec<&str> = rel.segments().collect();
        for dir_seg in &segs[..segs.len() - 1] {
            target.push(dir_seg);
            if staged_dirs.insert(target.clone()) {
                host.fs
                    .create_dir_all(&target)
                    .map_err(|e| Error::from_io("loops.io", e))?;
            }
        }
        target.push(segs[segs.len() - 1]);
        // L2 Windows-safe order: write Private -> sync_file -> set_readonly(true) on files only.
        host.fs
            .write_new(&target, bytes, FileMode::Private)
            .map_err(|e| Error::from_io("loops.io", e))?;
        host.fs
            .sync_file(&target)
            .map_err(|e| Error::from_io("loops.io", e))?;
        host.fs
            .set_readonly(&target, true)
            .map_err(|e| Error::from_io("loops.io", e))?;
    }

    let manifest_bytes = xqua_cas::canonical_json(&pack.manifest)?;
    let pack_json = stage.join("pack.json");
    host.fs
        .write_new(&pack_json, &manifest_bytes, FileMode::Private)
        .map_err(|e| Error::from_io("loops.io", e))?;
    host.fs
        .sync_file(&pack_json)
        .map_err(|e| Error::from_io("loops.io", e))?;
    host.fs
        .set_readonly(&pack_json, true)
        .map_err(|e| Error::from_io("loops.io", e))?;

    // Sync directories bottom-up (deepest first).
    let mut dirs_by_depth: Vec<PathBuf> = staged_dirs.into_iter().collect();
    dirs_by_depth.sort_by(|a, b| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then_with(|| a.cmp(b))
    });
    for d in dirs_by_depth {
        host.fs
            .sync_dir(&d)
            .map_err(|e| Error::from_io("loops.io", e))?;
    }
    host.fs
        .sync_dir(stage)
        .map_err(|e| Error::from_io("loops.io", e))?;

    // L3 explicit pre-rename failpoint.
    host.fp
        .check("loops.install.before_rename")
        .map_err(Error::from_fault)?;

    host.fs
        .rename(stage, pack_dir)
        .map_err(|e| Error::from_io("loops.io", e))?;
    host.fs
        .sync_dir(&packs_dir(home))
        .map_err(|e| Error::from_io("loops.io", e))?;
    Ok(())
}

/// List all installed packs from `<home>/loops/index.json` under rank `33s`.
pub fn list(home: &Home, host: &Host<'_>) -> Result<ListReport> {
    ensure_loops_dirs(home, host)?;
    let _store_guard = lock_with(
        host.fs,
        &store_lock_path(home),
        LockMode::Shared,
        home.lock_deadline_ns(),
        host.clock,
    )?;
    let index = load_index(home, host)?;
    drop(_store_guard);

    let mut alias_map: BTreeMap<&PackHash, Vec<String>> = BTreeMap::new();
    for (alias, hash) in &index.aliases {
        alias_map
            .entry(hash)
            .or_default()
            .push(alias.as_str().to_string());
    }
    for aliases in alias_map.values_mut() {
        aliases.sort();
    }

    let mut packs: Vec<ListPackItem> = index
        .packs
        .values()
        .map(|entry| ListPackItem {
            name: entry.name.as_str().to_string(),
            version: entry.version.clone(),
            sha256: entry.sha256.as_str().to_string(),
            aliases: alias_map.remove(&entry.sha256).unwrap_or_default(),
            file_count: entry.file_count,
            total_bytes: entry.total_bytes,
            installed_ms: entry.installed_ms,
        })
        .collect();
    packs.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.sha256.cmp(&b.sha256)));
    Ok(ListReport { packs })
}

/// Resolve a `<name-or-hash>` string to `(PackHash, display_name)` using `index.json`
/// under rank `33s` when needed.
pub(crate) fn resolve_pack_hash(
    home: &Home,
    host: &Host<'_>,
    name_or_hash: &str,
) -> Result<(PackHash, Option<String>)> {
    ensure_loops_dirs(home, host)?;
    if let Ok(hash) = PackHash::parse(name_or_hash) {
        let _store_guard = lock_with(
            host.fs,
            &store_lock_path(home),
            LockMode::Shared,
            home.lock_deadline_ns(),
            host.clock,
        )?;
        let index = load_index(home, host)?;
        let known_name = index.packs.get(&hash).map(|e| e.name.as_str().to_string());
        drop(_store_guard);
        return Ok((hash, known_name));
    }
    let alias = PackName::parse(name_or_hash)?;
    let _store_guard = lock_with(
        host.fs,
        &store_lock_path(home),
        LockMode::Shared,
        home.lock_deadline_ns(),
        host.clock,
    )?;
    let index = load_index(home, host)?;
    let resolved = index.aliases.get(&alias).cloned();
    drop(_store_guard);
    match resolved {
        Some(hash) => Ok((hash, Some(alias.as_str().to_string()))),
        None => Err(Error::operational(
            "loops.pack_not_found",
            format!("loop pack alias {name_or_hash:?} is not installed"),
        )),
    }
}

/// Load and verify one installed pack under rank `34s` for `agents sync`.
pub(crate) fn load_verified_pack(
    home: &Home,
    host: &Host<'_>,
    hash: &PackHash,
    display_name: Option<&str>,
) -> Result<LoadedPack> {
    ensure_loops_dirs(home, host)?;
    let _shard_guard = lock_with(
        host.fs,
        &shard_lock_path(home, hash),
        LockMode::Shared,
        home.lock_deadline_ns(),
        host.clock,
    )?;
    let pack_dir = packs_dir(home).join(hash.as_str());
    if host
        .fs
        .is_symlink(&pack_dir)
        .map_err(|e| Error::from_io("loops.io", e))?
    {
        return Err(Error::invariant(
            "loops.store_corrupt",
            format!("installed pack path {} is a symlink", pack_dir.display()),
        ));
    }
    if let Err(e) = host.fs.metadata(&pack_dir) {
        if e.kind() == std::io::ErrorKind::NotFound {
            return Err(Error::operational(
                "loops.pack_not_found",
                format!("loop pack {hash} is not installed"),
            ));
        }
        return Err(Error::from_io("loops.io", e));
    }
    let (res, loaded) =
        verify_pack_on_disk(home, host, hash, display_name, BudgetOverrides::default());
    drop(_shard_guard);

    if !res.integrity_ok {
        let code = classify_integrity_code(&res);
        return Err(Error::invariant(
            code,
            format!("installed pack {hash} failed integrity verification"),
        ));
    }
    loaded.ok_or_else(|| {
        Error::invariant(
            "loops.store_corrupt",
            format!("installed pack {hash} could not be loaded"),
        )
    })
}

/// Verify one or all installed loop packs against `xqua/loop-pack/v1` SHA-256,
/// authenticated `pack.json`, layout/frontmatter, symlinks, and effective budgets.
pub fn verify(home: &Home, host: &Host<'_>, req: &VerifyRequest) -> Result<VerifyReport> {
    ensure_loops_dirs(home, host)?;

    // L9: when xqua.toml is absent in --workspace, use ByteBudgets::default() merged with loop.toml.
    let (ws_cfg, ws_budgets) = match &req.workspace {
        Some(ws) => {
            let root = resolve_workspace_root(host, ws)?;
            let cfg = load_workspace_loops_config(host, &root)?;
            let budgets = cfg.as_ref().map(|c| c.budgets).unwrap_or_default();
            (cfg, budgets)
        }
        None => (None, BudgetOverrides::default()),
    };

    let mut results = Vec::new();
    let mut store_corrupt_seen = false;

    if req.all {
        let _store_guard = lock_with(
            host.fs,
            &store_lock_path(home),
            LockMode::Shared,
            home.lock_deadline_ns(),
            host.clock,
        )?;
        let index = load_index(home, host)?;
        let disk_entries = match host.fs.read_dir_strict(&packs_dir(home)) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => {
                return Err(Error::invariant(
                    "loops.store_corrupt",
                    format!("cannot read loops/packs: {e}"),
                ));
            }
        };
        drop(_store_guard);

        let mut indexed_hashes: BTreeMap<PackHash, String> = BTreeMap::new();
        for (h, entry) in &index.packs {
            indexed_hashes.insert(h.clone(), entry.name.as_str().to_string());
        }

        let mut disk_hashes: BTreeSet<PackHash> = BTreeSet::new();
        let mut stray_disk_entries: Vec<(String, bool)> = Vec::new();
        for entry in disk_entries {
            let abs = packs_dir(home).join(&entry.name);
            let is_link = host.fs.is_symlink(&abs).unwrap_or(false);
            if let Ok(h) = PackHash::parse(&entry.name) {
                disk_hashes.insert(h);
            } else {
                stray_disk_entries.push((entry.name, is_link));
            }
        }

        // Flag invalid/stray entries in loops/packs/.
        for (name, is_link) in stray_disk_entries {
            store_corrupt_seen = true;
            results.push(VerifyPackResult {
                name: name.clone(),
                expected_sha256: name.clone(),
                actual_sha256: None,
                integrity_ok: false,
                budgets_ok: true,
                tampered_files: Vec::new(),
                missing_files: Vec::new(),
                extra_files: if is_link {
                    Vec::new()
                } else {
                    vec![name.clone()]
                },
                symlinks: if is_link { vec![name] } else { Vec::new() },
                budget_violations: Vec::new(),
            });
        }

        // Collect union of all hashes: indexed packs, alias targets, and on-disk hash dirs.
        let mut all_hashes: BTreeSet<PackHash> = BTreeSet::new();
        all_hashes.extend(indexed_hashes.keys().cloned());
        all_hashes.extend(disk_hashes.iter().cloned());
        for h in index.aliases.values() {
            all_hashes.insert(h.clone());
        }

        for hash in all_hashes {
            let is_indexed = indexed_hashes.contains_key(&hash);
            let is_on_disk = disk_hashes.contains(&hash);
            let name_hint = indexed_hashes.get(&hash).map(String::as_str);

            let _shard_guard = lock_with(
                host.fs,
                &shard_lock_path(home, &hash),
                LockMode::Shared,
                home.lock_deadline_ns(),
                host.clock,
            )?;
            let (mut res, _) = verify_pack_on_disk(home, host, &hash, name_hint, ws_budgets);
            drop(_shard_guard);

            // L4: flag unindexed packs/<hash> directories and dangling index.json entries.
            if !is_indexed && is_on_disk {
                store_corrupt_seen = true;
                res.integrity_ok = false;
                res.extra_files
                    .push(format!("unindexed:packs/{}", hash.as_str()));
                res.extra_files.sort();
                res.extra_files.dedup();
            } else if is_indexed && !is_on_disk {
                store_corrupt_seen = true;
                res.integrity_ok = false;
                if res.missing_files.is_empty() {
                    res.missing_files.push("pack.json".to_string());
                }
            } else if !is_indexed && !is_on_disk {
                // Dangling alias pointing to missing pack not in index.packs and not on disk.
                store_corrupt_seen = true;
                res.integrity_ok = false;
                res.missing_files
                    .push(format!("dangling_alias:{}", hash.as_str()));
                res.missing_files.sort();
                res.missing_files.dedup();
            }
            if !res.integrity_ok && classify_integrity_code(&res) == "loops.store_corrupt" {
                store_corrupt_seen = true;
            }
            results.push(res);
        }
    } else {
        let (target_hash, name_hint) = if let Some(spec) = &req.target {
            resolve_pack_hash(home, host, spec)?
        } else {
            let pinned = ws_cfg
                .as_ref()
                .and_then(|c| c.sha256.clone())
                .ok_or_else(|| {
                    Error::operational(
                        "loops.not_pinned",
                        "no pack specified and no [loops].sha256 pinned in xqua.toml",
                    )
                })?;
            let hint = ws_cfg
                .as_ref()
                .and_then(|c| c.name.as_ref().map(|n| n.as_str().to_string()));
            (pinned, hint)
        };

        let _shard_guard = lock_with(
            host.fs,
            &shard_lock_path(home, &target_hash),
            LockMode::Shared,
            home.lock_deadline_ns(),
            host.clock,
        )?;
        let pack_dir = packs_dir(home).join(target_hash.as_str());
        let is_link = host
            .fs
            .is_symlink(&pack_dir)
            .map_err(|e| Error::from_io("loops.io", e))?;
        if !is_link
            && matches!(host.fs.metadata(&pack_dir), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        {
            return Err(Error::operational(
                "loops.pack_not_found",
                format!("loop pack {target_hash} is not installed"),
            ));
        }
        let (res, _) =
            verify_pack_on_disk(home, host, &target_hash, name_hint.as_deref(), ws_budgets);
        drop(_shard_guard);
        if !res.integrity_ok && classify_integrity_code(&res) == "loops.store_corrupt" {
            store_corrupt_seen = true;
        }
        results.push(res);
    }

    let verified_count = results.len();
    let failed_count = results
        .iter()
        .filter(|r| !r.integrity_ok || !r.budgets_ok)
        .count();

    let code = if failed_count == 0 {
        None
    } else if results.iter().any(|r| !r.integrity_ok) {
        if store_corrupt_seen {
            Some("loops.store_corrupt".to_string())
        } else {
            Some("loops.hash_mismatch".to_string())
        }
    } else {
        Some("loops.budget_exceeded".to_string())
    };

    Ok(VerifyReport {
        code,
        verified_count,
        failed_count,
        results,
    })
}

fn classify_integrity_code(res: &VerifyPackResult) -> &'static str {
    if !res.symlinks.is_empty()
        || !res.missing_files.is_empty()
        || !res.extra_files.is_empty()
        || res.actual_sha256.is_none()
        || res.tampered_files.iter().any(|f| f == "pack.json")
    {
        "loops.store_corrupt"
    } else {
        "loops.hash_mismatch"
    }
}

/// Perform full L1/L5 on-disk verification for one pack directory under `34s`/`34x`.
fn verify_pack_on_disk(
    home: &Home,
    host: &Host<'_>,
    expected_hash: &PackHash,
    name_hint: Option<&str>,
    ws_budgets: BudgetOverrides,
) -> (VerifyPackResult, Option<LoadedPack>) {
    let pack_dir = packs_dir(home).join(expected_hash.as_str());
    let mut name = name_hint.unwrap_or(expected_hash.as_str()).to_string();
    let mut tampered_files = Vec::new();
    let mut missing_files = Vec::new();
    let mut extra_files = Vec::new();
    let mut symlinks = Vec::new();
    let mut integrity_ok = true;

    if host.fs.is_symlink(&pack_dir).unwrap_or(true) {
        symlinks.push(".".to_string());
        return (
            VerifyPackResult {
                name,
                expected_sha256: expected_hash.as_str().to_string(),
                actual_sha256: None,
                integrity_ok: false,
                budgets_ok: true,
                tampered_files,
                missing_files,
                extra_files,
                symlinks,
                budget_violations: Vec::new(),
            },
            None,
        );
    }

    let root_meta = match host.fs.metadata(&pack_dir) {
        Ok(m) if m.is_dir => m,
        _ => {
            missing_files.push("pack.json".to_string());
            return (
                VerifyPackResult {
                    name,
                    expected_sha256: expected_hash.as_str().to_string(),
                    actual_sha256: None,
                    integrity_ok: false,
                    budgets_ok: true,
                    tampered_files,
                    missing_files,
                    extra_files,
                    symlinks,
                    budget_violations: Vec::new(),
                },
                None,
            );
        }
    };
    let _ = root_meta;

    let top_entries = match host.fs.read_dir_strict(&pack_dir) {
        Ok(entries) => entries,
        Err(_) => {
            return (
                VerifyPackResult {
                    name,
                    expected_sha256: expected_hash.as_str().to_string(),
                    actual_sha256: None,
                    integrity_ok: false,
                    budgets_ok: true,
                    tampered_files: vec!["pack.json".to_string()],
                    missing_files,
                    extra_files,
                    symlinks,
                    budget_violations: Vec::new(),
                },
                None,
            );
        }
    };

    let mut saw_pack_json = false;
    let mut saw_files_dir = false;
    for entry in top_entries {
        let abs = pack_dir.join(&entry.name);
        if host.fs.is_symlink(&abs).unwrap_or(true) {
            integrity_ok = false;
            symlinks.push(entry.name);
            continue;
        }
        match entry.name.as_str() {
            "pack.json" => {
                if !entry.is_dir && host.fs.is_regular_file(&abs).unwrap_or(false) {
                    saw_pack_json = true;
                } else {
                    integrity_ok = false;
                    tampered_files.push("pack.json".to_string());
                }
            }
            "files" => {
                if entry.is_dir {
                    saw_files_dir = true;
                } else {
                    integrity_ok = false;
                    extra_files.push("files".to_string());
                }
            }
            other => {
                integrity_ok = false;
                extra_files.push(other.to_string());
            }
        }
    }

    if !saw_pack_json {
        integrity_ok = false;
        missing_files.push("pack.json".to_string());
    }
    if !saw_files_dir {
        integrity_ok = false;
        missing_files.push("files".to_string());
    }

    // Parse pack.json strictly.
    let parsed_manifest: Option<PackManifest> = if saw_pack_json {
        match host.fs.read(&pack_dir.join("pack.json")) {
            Ok(bytes) => match serde_json::from_slice::<PackManifest>(&bytes) {
                Ok(m) => {
                    name = m.name.as_str().to_string();
                    Some(m)
                }
                Err(_) => {
                    integrity_ok = false;
                    tampered_files.push("pack.json".to_string());
                    None
                }
            },
            Err(_) => {
                integrity_ok = false;
                tampered_files.push("pack.json".to_string());
                None
            }
        }
    } else {
        None
    };

    // Walk files/ reading exact raw bytes without transformation.
    let mut disk_files: BTreeMap<RelPosixPath, Vec<u8>> = BTreeMap::new();
    if saw_files_dir {
        walk_store_files(
            host,
            &pack_dir.join("files"),
            "",
            0,
            &mut disk_files,
            &mut symlinks,
            &mut extra_files,
            &mut integrity_ok,
        );
    }

    let actual_sha256 = if saw_files_dir {
        Some(compute_pack_sha256(&disk_files))
    } else {
        None
    };

    if let Some(manifest) = &parsed_manifest {
        for (rel, expected_entry) in &manifest.files {
            match disk_files.get(rel) {
                None => {
                    integrity_ok = false;
                    missing_files.push(rel.as_str().to_string());
                }
                Some(bytes) => {
                    let actual_len = bytes.len() as u64;
                    let actual_file_sha = sha256_hex(bytes);
                    if actual_len != expected_entry.len || actual_file_sha != expected_entry.sha256
                    {
                        integrity_ok = false;
                        tampered_files.push(rel.as_str().to_string());
                    }
                }
            }
        }
        for rel in disk_files.keys() {
            if !manifest.files.contains_key(rel) {
                integrity_ok = false;
                extra_files.push(rel.as_str().to_string());
            }
        }
        if &manifest.sha256 != expected_hash {
            integrity_ok = false;
            tampered_files.push("pack.json".to_string());
        }
    }

    if actual_sha256.as_ref() != Some(expected_hash) {
        integrity_ok = false;
    }

    // L1: re-derive PackManifest from files/ and assert exact equality with pack.json.
    // Only blame pack.json when files/ itself is intact, when pack.json lacks any manifest
    // source entry, or when metadata derived from an untampered active manifest source
    // (loop.toml or plugin.json) disagrees with pack.json.
    let loaded = if saw_files_dir && symlinks.is_empty() {
        match validate_and_build_pack(disk_files, &BTreeSet::new()) {
            Ok(derived) => {
                if let Some(manifest) = &parsed_manifest {
                    let files_intact = tampered_files.is_empty()
                        && missing_files.is_empty()
                        && extra_files.is_empty();
                    let loop_toml_key = RelPosixPath::parse("loop.toml").expect("loop.toml");
                    let plugin_json_key = RelPosixPath::parse("plugin.json").expect("plugin.json");
                    let expected_manifest_src = if manifest.files.contains_key(&loop_toml_key) {
                        Some("loop.toml")
                    } else if manifest.files.contains_key(&plugin_json_key) {
                        Some("plugin.json")
                    } else {
                        None
                    };
                    let derived_manifest_src = if derived.files.contains_key(&loop_toml_key) {
                        Some("loop.toml")
                    } else if derived.files.contains_key(&plugin_json_key) {
                        Some("plugin.json")
                    } else {
                        None
                    };
                    let manifest_src_intact = expected_manifest_src.is_some()
                        && expected_manifest_src == derived_manifest_src
                        && expected_manifest_src.is_some_and(|src| {
                            !tampered_files.iter().any(|f| f == src)
                                && !missing_files.iter().any(|f| f == src)
                                && !extra_files.iter().any(|f| f == src)
                        });
                    let metadata_mismatch = manifest_src_intact
                        && (derived.manifest.schema != manifest.schema
                            || derived.manifest.name != manifest.name
                            || derived.manifest.version != manifest.version
                            || derived.manifest.description != manifest.description
                            || derived.manifest.budgets != manifest.budgets);
                    if (files_intact && &derived.manifest != manifest)
                        || metadata_mismatch
                        || expected_manifest_src.is_none()
                    {
                        integrity_ok = false;
                        tampered_files.push("pack.json".to_string());
                    }
                }
                Some(derived)
            }
            Err(_) => {
                integrity_ok = false;
                None
            }
        }
    } else {
        None
    };

    tampered_files.sort();
    tampered_files.dedup();
    missing_files.sort();
    missing_files.dedup();
    extra_files.sort();
    extra_files.dedup();
    symlinks.sort();
    symlinks.dedup();

    let budget_violations = if integrity_ok {
        if let Some(pack) = &loaded {
            let effective = ws_budgets.apply(pack.manifest.budgets);
            check_pack_budgets(&pack.files, &effective)
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };
    let budgets_ok = budget_violations.is_empty();

    let result = VerifyPackResult {
        name,
        expected_sha256: expected_hash.as_str().to_string(),
        actual_sha256: actual_sha256.map(|h| h.as_str().to_string()),
        integrity_ok,
        budgets_ok,
        tampered_files,
        missing_files,
        extra_files,
        symlinks,
        budget_violations,
    };
    (result, if integrity_ok { loaded } else { None })
}

#[allow(clippy::too_many_arguments)]
fn walk_store_files(
    host: &Host<'_>,
    dir_abs: &Path,
    rel_prefix: &str,
    depth: usize,
    disk_files: &mut BTreeMap<RelPosixPath, Vec<u8>>,
    symlinks: &mut Vec<String>,
    extra_files: &mut Vec<String>,
    integrity_ok: &mut bool,
) -> usize {
    if depth > MAX_DIR_DEPTH {
        *integrity_ok = false;
        extra_files.push(rel_prefix.to_string());
        return 0;
    }
    let entries = match host.fs.read_dir_strict(dir_abs) {
        Ok(e) => e,
        Err(_) => {
            *integrity_ok = false;
            return 0;
        }
    };
    let mut file_count = 0usize;
    for entry in entries {
        let abs = dir_abs.join(&entry.name);
        let rel_str = if rel_prefix.is_empty() {
            entry.name.clone()
        } else {
            format!("{rel_prefix}/{}", entry.name)
        };
        if host.fs.is_symlink(&abs).unwrap_or(true) {
            *integrity_ok = false;
            symlinks.push(rel_str);
            continue;
        }
        let Ok(rel) = RelPosixPath::parse(&rel_str) else {
            *integrity_ok = false;
            extra_files.push(rel_str);
            continue;
        };
        if entry.is_dir {
            let sub_files = walk_store_files(
                host,
                &abs,
                rel.as_str(),
                depth + 1,
                disk_files,
                symlinks,
                extra_files,
                integrity_ok,
            );
            // L1: packs/<hash>/files/ must contain zero empty subdirectories.
            if sub_files == 0 {
                *integrity_ok = false;
                extra_files.push(rel_str);
            }
            file_count += sub_files;
        } else {
            if !host.fs.is_regular_file(&abs).unwrap_or(false) {
                *integrity_ok = false;
                extra_files.push(rel_str);
                continue;
            }
            match host.fs.read(&abs) {
                Ok(bytes) => {
                    disk_files.insert(rel, bytes);
                    file_count += 1;
                }
                Err(_) => {
                    *integrity_ok = false;
                    extra_files.push(rel_str);
                }
            }
        }
    }
    file_count
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use xqua_home::MapEnv;
    use xqua_os::Fs;
    use xqua_os_sim::{SimClock, SimFaults, SimFs, Suffix};

    use super::*;

    fn write_sim_pack(fs: &SimFs, root: &Path) {
        fs.write_new(
            &root.join("loop.toml"),
            b"schema = 1\nname = \"demo\"\nversion = \"1.0.0\"\n",
            FileMode::Private,
        )
        .unwrap();
        fs.write_new(
            &root.join("rules/core.md"),
            b"---\ntrigger: always_on\ndescription: Core rule\n---\n\n# Core\n",
            FileMode::Private,
        )
        .unwrap();
    }

    #[test]
    fn test_simfs_crash_before_rename_leaves_no_partial_pack_and_sweeps_orphan() {
        let fs = SimFs::new();
        let clock = SimClock::new();
        let faults = SimFaults::new();
        faults.crash_on("loops.install.before_rename", 1);

        let host = Host::new(&fs, &clock, &faults);
        let env = MapEnv::new().with_var("XQUA_HOME", "/xqua-home");
        let home = Home::resolve(&env, &host).expect("resolve");
        home.ensure(&host).expect("ensure");

        let src = PathBuf::from("/src-pack");
        write_sim_pack(&fs, &src);

        // First install crashes at failpoint before rename.
        let err = install(
            &home,
            &host,
            &InstallRequest {
                source_path: src.clone(),
                name_override: None,
                workspace: None,
                no_pin: true,
            },
        )
        .expect_err("must crash at failpoint");
        assert_eq!(err.code, "os.failpoint_crash");
        assert!(fs.read_dir(&packs_dir(&home)).unwrap().is_empty());

        // Plant a simulated dead orphan dir in loops/staging/ (as if SIGKILL skipped cleanup).
        fs.write_new(
            &staging_dir(&home).join("deadbeef/files/old.txt"),
            b"orphan",
            FileMode::ReadOnly,
        )
        .unwrap();

        // Retry without fault: sweeps orphan and publishes cleanly.
        let clean_faults = SimFaults::new();
        let clean_host = Host::new(&fs, &clock, &clean_faults);
        let report = install(
            &home,
            &clean_host,
            &InstallRequest {
                source_path: src,
                name_override: None,
                workspace: None,
                no_pin: true,
            },
        )
        .expect("retry install");
        assert!(!report.already_installed);
        assert!(fs.read_dir(&staging_dir(&home)).unwrap().is_empty());

        // Simulate power loss AFTER install: pack and index were synced, so both survive.
        fs.power_loss(|_, _| Suffix::Drop);
        let verified = verify(
            &home,
            &clean_host,
            &VerifyRequest {
                target: None,
                workspace: None,
                all: true,
            },
        )
        .expect("verify after power loss");
        assert_eq!(verified.exit_code(), 0);
        assert_eq!(verified.verified_count, 1);
    }

    #[test]
    fn test_simfs_reconciles_index_after_post_rename_crash() {
        let fs = SimFs::new();
        let clock = SimClock::new();
        let faults = SimFaults::new();
        let host = Host::new(&fs, &clock, &faults);
        let env = MapEnv::new().with_var("XQUA_HOME", "/xqua-home");
        let home = Home::resolve(&env, &host).expect("resolve");
        home.ensure(&host).expect("ensure");

        let src = PathBuf::from("/src-pack");
        write_sim_pack(&fs, &src);

        let first = install(
            &home,
            &host,
            &InstallRequest {
                source_path: src.clone(),
                name_override: None,
                workspace: None,
                no_pin: true,
            },
        )
        .expect("first install");

        // Simulate crash between packs/<hash> rename and index.json write by deleting index.json.
        fs.remove_file(&index_path(&home)).expect("remove index");

        // verify --all flags unindexed pack as loops.store_corrupt (exit 4).
        let corrupt = verify(
            &home,
            &host,
            &VerifyRequest {
                target: None,
                workspace: None,
                all: true,
            },
        )
        .expect("verify --all");
        assert_eq!(corrupt.exit_code(), xqua_os::EXIT_INVARIANT);
        assert_eq!(corrupt.code.as_deref(), Some("loops.store_corrupt"));

        // Retry install reconciles index.json cleanly (L4).
        let second = install(
            &home,
            &host,
            &InstallRequest {
                source_path: src,
                name_override: None,
                workspace: None,
                no_pin: true,
            },
        )
        .expect("reconcile install");
        assert!(second.already_installed);
        assert_eq!(second.sha256, first.sha256);

        let ok = verify(
            &home,
            &host,
            &VerifyRequest {
                target: None,
                workspace: None,
                all: true,
            },
        )
        .expect("verify after reconcile");
        assert_eq!(ok.exit_code(), 0);
    }

    #[test]
    fn test_plugin_json_only_pack_tamper_does_not_falsely_blame_pack_json() {
        let fs = SimFs::new();
        let clock = SimClock::new();
        let faults = SimFaults::new();
        let host = Host::new(&fs, &clock, &faults);
        let env = MapEnv::new().with_var("XQUA_HOME", "/xqua-home");
        let home = Home::resolve(&env, &host).expect("resolve");
        home.ensure(&host).expect("ensure");

        let src = PathBuf::from("/src-plugin-only");
        fs.write_new(
            &src.join("plugin.json"),
            br#"{"name":"demo","version":"1.0.0","description":"Demo pack"}"#,
            FileMode::Private,
        )
        .unwrap();
        fs.write_new(
            &src.join("rules/core.md"),
            b"---\ntrigger: always_on\ndescription: Core rule\n---\n\n# Core\n",
            FileMode::Private,
        )
        .unwrap();

        let installed = install(
            &home,
            &host,
            &InstallRequest {
                source_path: src,
                name_override: None,
                workspace: None,
                no_pin: true,
            },
        )
        .expect("install plugin-only pack");

        let pack_dir = packs_dir(&home).join(&installed.sha256);
        let plugin_path = pack_dir.join("files/plugin.json");
        let orig_plugin = fs.read(&plugin_path).unwrap();

        // 1. Tamper files/plugin.json metadata only: must blame plugin.json, NOT pack.json.
        fs.set_readonly(&plugin_path, false).unwrap();
        fs.remove_file(&plugin_path).unwrap();
        fs.write_new(
            &plugin_path,
            br#"{"name":"demo","version":"9.9.9","description":"Tampered"}"#,
            FileMode::Private,
        )
        .unwrap();

        let v1 = verify(
            &home,
            &host,
            &VerifyRequest {
                target: Some(installed.sha256.clone()),
                workspace: None,
                all: false,
            },
        )
        .expect("verify tampered plugin.json");
        assert_eq!(v1.exit_code(), xqua_os::EXIT_INVARIANT);
        assert_eq!(v1.results[0].tampered_files, vec!["plugin.json"]);

        // Restore plugin.json.
        fs.remove_file(&plugin_path).unwrap();
        fs.write_new(&plugin_path, &orig_plugin, FileMode::ReadOnly)
            .unwrap();

        // 2. Plant an extra rogue loop.toml alongside untampered plugin.json: must NOT blame pack.json.
        let rogue_loop = pack_dir.join("files/loop.toml");
        fs.write_new(
            &rogue_loop,
            b"schema = 1\nname = \"demo\"\nversion = \"2.0.0\"\n",
            FileMode::Private,
        )
        .unwrap();
        let v2 = verify(
            &home,
            &host,
            &VerifyRequest {
                target: Some(installed.sha256.clone()),
                workspace: None,
                all: false,
            },
        )
        .expect("verify extra loop.toml");
        assert_eq!(v2.exit_code(), xqua_os::EXIT_INVARIANT);
        assert_eq!(v2.results[0].extra_files, vec!["loop.toml"]);
        assert!(v2.results[0].tampered_files.is_empty());
        fs.remove_file(&rogue_loop).unwrap();

        // 3. Tamper both rules/core.md and pack.json metadata while plugin.json is intact:
        //    must blame BOTH pack.json and rules/core.md.
        let rule_path = pack_dir.join("files/rules/core.md");
        fs.set_readonly(&rule_path, false).unwrap();
        fs.remove_file(&rule_path).unwrap();
        fs.write_new(
            &rule_path,
            b"---\ntrigger: always_on\ndescription: Core rule\n---\n\n# Tampered\n",
            FileMode::Private,
        )
        .unwrap();
        let pj_path = pack_dir.join("pack.json");
        let orig_pj = fs.read(&pj_path).unwrap();
        let mut pj_val: serde_json::Value = serde_json::from_slice(&orig_pj).unwrap();
        pj_val["version"] = serde_json::json!("9.9.9");
        fs.set_readonly(&pj_path, false).unwrap();
        fs.remove_file(&pj_path).unwrap();
        fs.write_new(
            &pj_path,
            &serde_json::to_vec(&pj_val).unwrap(),
            FileMode::Private,
        )
        .unwrap();

        let v3 = verify(
            &home,
            &host,
            &VerifyRequest {
                target: Some(installed.sha256),
                workspace: None,
                all: false,
            },
        )
        .expect("verify tampered rule + pack.json");
        assert_eq!(v3.exit_code(), xqua_os::EXIT_INVARIANT);
        assert_eq!(
            v3.results[0].tampered_files,
            vec!["pack.json", "rules/core.md"]
        );
    }
}
