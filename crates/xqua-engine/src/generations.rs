//! Intra-engine-dir artifact generation tracking and pruning.
//!
//! Keeps superseded binary, test, script, and library artifacts from growing
//! `<engine_dir>/<profile>/deps/` and `build/` without bound while keeping
//! alternating modes (`check`, `build`, `clippy`, `test`) in separate slots and
//! adding zero I/O on warm no-ops under budget.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

use serde::{Deserialize, Serialize};
use serde_json::json;
use xqua_bridge::{Note, remove_tree, tree_bytes};
use xqua_home::Home;
use xqua_os::{Error, Host, Result, replace_unsynced};

use crate::{
    graph::{CompileKind, Target},
    incremental, keys,
    plan::EnginePlan,
    rustc_args::{self, Layout},
};

const SCHEMA_VERSION: u32 = 1;
const FILE_NAME: &str = "generations.json";
const AUTO_KEEP_GENERATIONS: usize = 2;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct Generations {
    v: u32,
    slots: BTreeMap<String, Vec<Generation>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Generation {
    metadata: String,
    extra: String,
    last_used_ms: u64,
    paths: Vec<String>,
    bytes: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PruneReport {
    pub(crate) removed: usize,
    pub(crate) bytes: u64,
}

fn generations_path(engine_dir: &Path) -> PathBuf {
    engine_dir.join(FILE_NAME)
}

fn load_generations(engine_dir: &Path) -> Generations {
    let Ok(bytes) = std::fs::read(generations_path(engine_dir)) else {
        return Generations {
            v: SCHEMA_VERSION,
            slots: BTreeMap::new(),
        };
    };
    match serde_json::from_slice::<Generations>(&bytes) {
        Ok(generations) if generations.v == SCHEMA_VERSION => generations,
        _ => Generations {
            v: SCHEMA_VERSION,
            slots: BTreeMap::new(),
        },
    }
}

fn save_generations(
    host: &Host<'_>,
    home: &Home,
    engine_dir: &Path,
    generations: &Generations,
) -> Result<()> {
    replace_unsynced(
        host.fs,
        &home.cas_tmp(),
        &generations_path(engine_dir),
        &keys::canon(generations),
    )
    .map_err(|e| Error::from_io("engine.generations", e))
}

fn rel_forward(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let parts: Vec<String> = rel
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn slot_key(plan: &EnginePlan, layout: &Layout, unit: usize) -> String {
    let graph = &plan.graph;
    let u = &graph.units[unit];
    let pkg = &graph.packages[u.key.pkg].manifest;
    let profile_dir = match u.key.kind {
        CompileKind::Host => &layout.host_profile_dir,
        CompileKind::Target => &layout.target_profile_dir,
    };
    let profile_rel = rel_forward(&layout.engine_dir, profile_dir)
        .unwrap_or_else(|| plan.profile.dir().to_string());
    let target_label = match u.key.target {
        Target::Lib if graph.pkg(unit).is_proc_macro() => "proc-macro".to_string(),
        Target::Lib => "lib".to_string(),
        Target::Bin(index) => format!("bin:{}", pkg.bins[index].name),
        Target::Example(index) => format!("example:{}", pkg.examples[index].name),
        Target::BuildScript => "build-script".to_string(),
        Target::Run => "run".to_string(),
        Target::LibTest => "lib-test".to_string(),
        Target::BinTest(index) => format!("bin-test:{}", pkg.bins[index].name),
        Target::Test(index) => format!("test:{}", pkg.tests[index].name),
        Target::ExampleTest(index) => format!("example-test:{}", pkg.examples[index].name),
        Target::Bench(index) => format!("bench:{}", pkg.benches[index].name),
    };
    let version = if graph.pkg(unit).registry.is_some() {
        pkg.version.to_string()
    } else {
        "path".to_string()
    };
    format!(
        "{profile_rel}|{}|{}|{}|{}|{}",
        u.key.kind.as_str(),
        pkg.name,
        version,
        target_label,
        u.key.mode.as_str()
    )
}

fn default_auto_keep(_slot_key: &str) -> usize {
    AUTO_KEEP_GENERATIONS
}

fn collect_unit_paths(plan: &EnginePlan, layout: &Layout, unit: usize) -> Vec<String> {
    let u = &plan.graph.units[unit];
    let mut set = BTreeSet::new();
    let mut push = |path: &Path| {
        if let Some(rel) = rel_forward(&layout.engine_dir, path) {
            set.insert(rel);
        }
    };

    if u.key.target == Target::Run {
        let out = rustc_args::out_dir(&plan.graph, layout, unit);
        if let Some(parent) = out.parent() {
            push(parent);
        }
    } else if u.key.target == Target::BuildScript {
        let dir = rustc_args::script_dir(&plan.graph, layout, unit);
        push(&dir);
    } else {
        let art = rustc_args::artifacts(&plan.graph, layout, unit);
        for candidate in [art.rmeta, art.link, art.cdylib, art.staticlib]
            .into_iter()
            .flatten()
        {
            push(&candidate);
        }
        push(&art.dep_info);
        let stem = format!("{}-{}", plan.graph.crate_name(unit), u.extra);
        let stem_under = stem.replace('-', "_");
        for companion in [
            format!("{stem}.pdb"),
            format!("{stem_under}.pdb"),
            format!("{stem}.dwp"),
            format!("{stem}.dSYM"),
        ] {
            let path = art.out_dir.join(companion);
            if path.exists() {
                push(&path);
            }
        }
    }

    let folder = incremental::unit_dir(&plan.graph, layout, unit);
    if folder.is_dir() {
        push(&folder);
    }

    let thinlto = layout.target_profile_dir.join("thinlto").join(format!(
        "{}-{}",
        plan.graph.crate_name(unit),
        u.metadata
    ));
    if thinlto.is_dir() {
        push(&thinlto);
    }

    let units_dir = layout.units_for(u.key.kind);
    let mode = u.key.mode.as_str();
    for ext in ["json", "diag", "directives"] {
        push(&units_dir.join(format!("{}-{mode}.{ext}", u.metadata)));
    }
    set.into_iter().collect()
}

fn generation_bytes(engine_dir: &Path, paths: &[String]) -> u64 {
    paths
        .iter()
        .map(|rel| tree_bytes(&engine_dir.join(rel)))
        .sum()
}

fn remove_rel_paths(
    engine_dir: &Path,
    paths: &[String],
    protected: &BTreeSet<String>,
) -> (usize, u64) {
    let mut removed = 0usize;
    let mut reclaimed = 0u64;
    for rel in paths {
        if protected.contains(rel) {
            continue;
        }
        let full = engine_dir.join(rel);
        let Ok(meta) = std::fs::symlink_metadata(&full) else {
            continue;
        };
        let size = tree_bytes(&full);
        if meta.is_dir() {
            remove_tree(&full);
            if !full.exists() {
                removed += 1;
                reclaimed = reclaimed.saturating_add(size);
            }
        } else if std::fs::remove_file(&full).is_ok() {
            removed += 1;
            reclaimed = reclaimed.saturating_add(size);
        }
    }
    (removed, reclaimed)
}

fn protected_union(slots: &BTreeMap<String, Vec<Generation>>) -> BTreeSet<String> {
    let mut protected = BTreeSet::new();
    for list in slots.values() {
        for record in list {
            for p in &record.paths {
                protected.insert(p.clone());
            }
        }
    }
    protected
}

fn prune_slots(
    slots: &mut BTreeMap<String, Vec<Generation>>,
    keep_for_slot: impl Fn(&str) -> usize,
    is_current: impl Fn(&str, &Generation) -> bool,
) -> Vec<Vec<String>> {
    let mut to_remove = Vec::new();
    let keys: Vec<String> = slots.keys().cloned().collect();
    for key in keys {
        let keep = keep_for_slot(&key);
        let Some(list) = slots.get_mut(&key) else {
            continue;
        };
        list.sort_by(|a, b| {
            b.last_used_ms
                .cmp(&a.last_used_ms)
                .then_with(|| a.extra.cmp(&b.extra))
        });
        let mut kept = Vec::new();
        for record in list.drain(..) {
            if is_current(&key, &record) || kept.len() < keep {
                kept.push(record);
            } else {
                to_remove.push(record.paths);
            }
        }
        if !kept.is_empty() {
            *list = kept;
        } else {
            slots.remove(&key);
        }
    }
    to_remove
}

/// Record finished units from this engine run and prune superseded or
/// over-budget generations within `plan.engine_dir`.
///
/// Returns `(pruned_something, notes)` so the receipt re-measures
/// `owner.bytes` whenever deletions occurred.
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_and_prune(
    host: &Host<'_>,
    home: &Home,
    plan: &EnginePlan,
    layout: &Layout,
    done: &[bool],
    executed: usize,
    shared_hits: usize,
    now_ms: u64,
    budget_bytes: u64,
) -> Result<(bool, Vec<Note>)> {
    let engine_dir = &plan.engine_dir;
    let mut generations = load_generations(engine_dir);
    let had_file = generations_path(engine_dir).is_file();

    let mut current_ids: BTreeSet<(String, String, String)> = BTreeSet::new();
    for (unit, &is_done) in done.iter().enumerate() {
        if !is_done {
            continue;
        }
        let u = &plan.graph.units[unit];
        let s_key = slot_key(plan, layout, unit);
        current_ids.insert((s_key.clone(), u.metadata.clone(), u.extra.clone()));
        let paths = collect_unit_paths(plan, layout, unit);
        let bytes = generation_bytes(engine_dir, &paths);
        let list = generations.slots.entry(s_key).or_default();
        if let Some(existing) = list
            .iter_mut()
            .find(|record| record.metadata == u.metadata && record.extra == u.extra)
        {
            existing.last_used_ms = now_ms;
            existing.paths = paths;
            existing.bytes = bytes;
        } else {
            list.push(Generation {
                metadata: u.metadata.clone(),
                extra: u.extra.clone(),
                last_used_ms: now_ms,
                paths,
                bytes,
            });
        }
    }

    let is_current = |slot: &str, record: &Generation| {
        current_ids.contains(&(
            slot.to_string(),
            record.metadata.clone(),
            record.extra.clone(),
        ))
    };

    // Pass 1: per-slot superseded generation cap.
    let mut victim_paths = prune_slots(&mut generations.slots, default_auto_keep, is_current);

    let mut barrier_called = false;
    let mut total_removed = 0usize;
    let mut total_reclaimed = 0u64;

    if !victim_paths.is_empty() {
        let protected = protected_union(&generations.slots);
        host.barrier()?;
        barrier_called = true;
        for paths in victim_paths.drain(..) {
            let (cnt, bytes) = remove_rel_paths(engine_dir, &paths, &protected);
            total_removed += cnt;
            total_reclaimed = total_reclaimed.saturating_add(bytes);
        }
    }

    // Pass 2: if this single engine dir still exceeds `budget_bytes`, drop the folders
    // of incremental compiles and splice caches, which only save time, then the oldest
    // non-current tracked generations, then untracked legacy artifacts.
    let mut current_bytes = tree_bytes(engine_dir);
    let mut cache_folders = incremental_folders(engine_dir);
    cache_folders.extend(thinlto_folders(engine_dir));
    cache_folders.extend(splice_folders(engine_dir));
    if current_bytes > budget_bytes && !cache_folders.is_empty() {
        if !barrier_called {
            host.barrier()?;
            barrier_called = true;
        }
        let (cnt, bytes) = remove_rel_paths(engine_dir, &cache_folders, &BTreeSet::new());
        total_removed += cnt;
        total_reclaimed = total_reclaimed.saturating_add(bytes);
        current_bytes = current_bytes.saturating_sub(bytes);
    }
    if current_bytes > budget_bytes {
        let mut non_current: Vec<(u64, String, String, String)> = Vec::new();
        for (slot, list) in &generations.slots {
            for record in list {
                if !is_current(slot, record) {
                    non_current.push((
                        record.last_used_ms,
                        slot.clone(),
                        record.metadata.clone(),
                        record.extra.clone(),
                    ));
                }
            }
        }
        non_current.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut victims = Vec::new();
        for (_, slot, meta, extra) in non_current {
            if current_bytes <= budget_bytes {
                break;
            }
            if let Some(list) = generations.slots.get_mut(&slot)
                && let Some(pos) = list
                    .iter()
                    .position(|record| record.metadata == meta && record.extra == extra)
            {
                let record = list.remove(pos);
                current_bytes = current_bytes.saturating_sub(record.bytes);
                victims.push(record.paths);
                if list.is_empty() {
                    generations.slots.remove(&slot);
                }
            }
        }
        if !victims.is_empty() {
            let protected = protected_union(&generations.slots);
            if !barrier_called {
                host.barrier()?;
                barrier_called = true;
            }
            for paths in victims {
                let (cnt, bytes) = remove_rel_paths(engine_dir, &paths, &protected);
                total_removed += cnt;
                total_reclaimed = total_reclaimed.saturating_add(bytes);
            }
        }

        // Legacy untracked artifact fallback inside `deps/` and `build/`.
        current_bytes = tree_bytes(engine_dir);
        if current_bytes > budget_bytes {
            let protected = protected_union(&generations.slots);
            let mut orphans = collect_untracked_artifacts(engine_dir, &protected);
            orphans.sort_by(|a, b| a.mtime_ms.cmp(&b.mtime_ms).then_with(|| a.rel.cmp(&b.rel)));
            let mut to_drop = Vec::new();
            for orphan in orphans {
                if current_bytes <= budget_bytes {
                    break;
                }
                current_bytes = current_bytes.saturating_sub(orphan.bytes);
                to_drop.push(orphan.rel);
            }
            if !to_drop.is_empty() {
                if !barrier_called {
                    host.barrier()?;
                }
                for rel in &to_drop {
                    let (cnt, bytes) =
                        remove_rel_paths(engine_dir, std::slice::from_ref(rel), &protected);
                    total_removed += cnt;
                    total_reclaimed = total_reclaimed.saturating_add(bytes);
                }
            }
        }
    }

    if executed > 0 || shared_hits > 0 || total_removed > 0 || !had_file {
        save_generations(host, home, engine_dir, &generations)?;
    }

    let mut notes = Vec::new();
    if total_removed > 0 {
        notes.push(Note {
            kind: "build.pruned",
            data: json!({
                "enginekey": plan.enginekey,
                "removed": total_removed,
                "bytes": total_reclaimed,
            }),
        });
    }
    Ok((total_removed > 0, notes))
}

/// Prune `engine_dir` down to `keep_latest` newest generations per slot/artifact
/// group (`keep_latest >= 1`). Handles both tracked `generations.json` entries
/// and legacy untracked artifacts in `deps/` and `build/`.
pub(crate) fn prune_engine_dir(
    host: &Host<'_>,
    home: &Home,
    engine_dir: &Path,
    keep_latest: usize,
    dry_run: bool,
) -> Result<PruneReport> {
    if !engine_dir.is_dir() {
        return Ok(PruneReport::default());
    }
    let keep_latest = keep_latest.max(1);
    let mut generations = load_generations(engine_dir);
    let victim_lists = prune_slots(&mut generations.slots, |_| keep_latest, |_, _| false);
    let protected = protected_union(&generations.slots);

    let mut prune_candidates: BTreeSet<String> = BTreeSet::new();
    for list in victim_lists {
        for rel in list {
            if !protected.contains(&rel) && engine_dir.join(&rel).exists() {
                prune_candidates.insert(rel);
            }
        }
    }

    prune_candidates.extend(incremental_folders(engine_dir));
    prune_candidates.extend(thinlto_folders(engine_dir));
    prune_candidates.extend(splice_folders(engine_dir));

    // Legacy / untracked artifact grouping across every `<profile_dir>`.
    for profile_dir in discover_profile_dirs(engine_dir) {
        collect_legacy_deps_victims(
            engine_dir,
            &profile_dir.join("deps"),
            &protected,
            keep_latest,
            &mut prune_candidates,
        );
        collect_legacy_build_victims(
            engine_dir,
            &profile_dir.join("build"),
            &protected,
            keep_latest,
            &mut prune_candidates,
        );
    }

    let mut report = PruneReport::default();
    if dry_run {
        for rel in &prune_candidates {
            let full = engine_dir.join(rel);
            if full.exists() {
                report.removed += 1;
                report.bytes = report.bytes.saturating_add(tree_bytes(&full));
            }
        }
        return Ok(report);
    }

    if prune_candidates.is_empty() {
        return Ok(report);
    }

    host.barrier()?;
    for rel in &prune_candidates {
        let (cnt, bytes) = remove_rel_paths(engine_dir, std::slice::from_ref(rel), &protected);
        report.removed += cnt;
        report.bytes = report.bytes.saturating_add(bytes);
    }

    if generations_path(engine_dir).is_file() || !generations.slots.is_empty() {
        save_generations(host, home, engine_dir, &generations)?;
    }
    Ok(report)
}

/// The folders of incremental compiles in every profile directory.
fn incremental_folders(engine_dir: &Path) -> Vec<String> {
    discover_profile_dirs(engine_dir)
        .iter()
        .map(|dir| dir.join(incremental::DIR))
        .filter(|dir| dir.is_dir())
        .filter_map(|dir| rel_forward(engine_dir, &dir))
        .collect()
}

/// The folders of ThinLTO module caches in every profile directory.
fn thinlto_folders(engine_dir: &Path) -> Vec<String> {
    discover_profile_dirs(engine_dir)
        .iter()
        .map(|dir| dir.join("thinlto"))
        .filter(|dir| dir.is_dir())
        .filter_map(|dir| rel_forward(engine_dir, &dir))
        .collect()
}

/// The folders of binary splicer baselines in every profile directory.
fn splice_folders(engine_dir: &Path) -> Vec<String> {
    discover_profile_dirs(engine_dir)
        .iter()
        .map(|dir| dir.join("splice"))
        .filter(|dir| dir.is_dir())
        .filter_map(|dir| rel_forward(engine_dir, &dir))
        .collect()
}

/// Remove those folders of an engine directory whose lock the caller holds.
pub(crate) fn drop_incremental(host: &Host<'_>, engine_dir: &Path) -> Result<()> {
    let folders = incremental_folders(engine_dir);
    if !folders.is_empty() {
        host.barrier()?;
        remove_rel_paths(engine_dir, &folders, &BTreeSet::new());
    }
    Ok(())
}

fn discover_profile_dirs(engine_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let is_profile =
        |p: &Path| p.join("deps").is_dir() || p.join("build").is_dir() || p.join("units").is_dir();
    let Ok(level1) = std::fs::read_dir(engine_dir) else {
        return out;
    };
    for entry in level1.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        if is_profile(&path) {
            out.push(path);
            continue;
        }
        let Ok(level2) = std::fs::read_dir(&path) else {
            continue;
        };
        for sub in level2.flatten() {
            let sub_path = sub.path();
            if sub_path.is_dir() && is_profile(&sub_path) {
                out.push(sub_path);
            }
        }
    }
    out
}

fn mtime_ms(path: &Path) -> u64 {
    std::fs::symlink_metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_millis() as u64)
}

fn is_hex16(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Split `<stem>-<16hex>[.<ext>]` (or `<stem>_<16hex>.pdb`) in `deps/`.
fn parse_deps_entry(name: &str) -> Option<(String, String, String)> {
    let (base, ext) = match name.split_once('.') {
        Some((b, e)) => (b, e),
        None => (name, ""),
    };
    if base.len() <= 17 {
        return None;
    }
    let split_at = base.len() - 17;
    let sep = base.as_bytes()[split_at];
    let hash = &base[split_at + 1..];
    let valid_sep = sep == b'-' || (sep == b'_' && ext == "pdb");
    if !valid_sep || !is_hex16(hash) {
        return None;
    }
    let stem_norm = base[..split_at].replace('-', "_");
    Some((stem_norm, hash.to_string(), ext.to_string()))
}

struct LegacyUnitEntry {
    mtime_ms: u64,
    hash: String,
    is_protected: bool,
    rels: Vec<String>,
}

fn collect_legacy_deps_victims(
    engine_dir: &Path,
    deps_dir: &Path,
    protected: &BTreeSet<String>,
    keep_latest: usize,
    out: &mut BTreeSet<String>,
) {
    let Ok(entries) = std::fs::read_dir(deps_dir) else {
        return;
    };
    // Aggregate by 16-hex unit hash first so `libfoo-<H>.rlib` and `foo-<H>.d`
    // stay together as one unit generation. Include protected paths when
    // counting kept generations so mixed tracked + legacy dirs respect `keep_latest`.
    let mut by_hash: BTreeMap<String, Vec<(String, String, String, u64)>> = BTreeMap::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some((stem_norm, hash, ext)) = parse_deps_entry(&name) else {
            continue;
        };
        let path = entry.path();
        let Some(rel) = rel_forward(engine_dir, &path) else {
            continue;
        };
        let mtime = mtime_ms(&path);
        by_hash
            .entry(hash)
            .or_default()
            .push((stem_norm, rel, ext, mtime));
    }

    let mut groups: BTreeMap<(String, bool), Vec<LegacyUnitEntry>> = BTreeMap::new();
    for (hash, files) in by_hash {
        let is_linked = files
            .iter()
            .any(|(_, _, ext, _)| !matches!(ext.as_str(), "rmeta" | "d" | "pdb" | "dwp" | "dSYM"));
        let primary_stem = files
            .iter()
            .find(|(_, _, ext, _)| !matches!(ext.as_str(), "d" | "pdb" | "dwp" | "dSYM"))
            .or_else(|| files.first())
            .map(|(stem, _, _, _)| stem.clone())
            .unwrap_or_default();
        let mtime_ms = files.iter().map(|(_, _, _, m)| *m).max().unwrap_or(0);
        let rels: Vec<String> = files.into_iter().map(|(_, r, _, _)| r).collect();
        let is_protected = rels.iter().any(|r| protected.contains(r));
        groups
            .entry((primary_stem, is_linked))
            .or_default()
            .push(LegacyUnitEntry {
                mtime_ms,
                hash,
                is_protected,
                rels,
            });
    }

    for (_, mut gens) in groups {
        gens.sort_by(|a, b| {
            b.mtime_ms
                .cmp(&a.mtime_ms)
                .then_with(|| a.hash.cmp(&b.hash))
        });
        let mut kept = 0usize;
        for entry in gens {
            if entry.is_protected || kept < keep_latest {
                kept += 1;
            } else {
                for rel in entry.rels {
                    if !protected.contains(&rel) {
                        out.insert(rel);
                    }
                }
            }
        }
    }
}

fn collect_legacy_build_victims(
    engine_dir: &Path,
    build_dir: &Path,
    protected: &BTreeSet<String>,
    keep_latest: usize,
    out: &mut BTreeSet<String>,
) {
    let Ok(entries) = std::fs::read_dir(build_dir) else {
        return;
    };
    let mut groups: BTreeMap<(String, bool), Vec<LegacyUnitEntry>> = BTreeMap::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.len() <= 17 || name.as_bytes()[name.len() - 17] != b'-' {
            continue;
        }
        let hash = &name[name.len() - 16..];
        if !is_hex16(hash) {
            continue;
        }
        let Some(rel) = rel_forward(engine_dir, &path) else {
            continue;
        };
        let pkg_prefix = name[..name.len() - 17].to_string();
        let is_run = path.join("out").is_dir();
        let is_protected = protected.contains(&rel);
        groups
            .entry((pkg_prefix, is_run))
            .or_default()
            .push(LegacyUnitEntry {
                mtime_ms: mtime_ms(&path),
                hash: rel.clone(),
                is_protected,
                rels: vec![rel],
            });
    }

    for (_, mut gens) in groups {
        gens.sort_by(|a, b| {
            b.mtime_ms
                .cmp(&a.mtime_ms)
                .then_with(|| a.hash.cmp(&b.hash))
        });
        let mut kept = 0usize;
        for entry in gens {
            if entry.is_protected || kept < keep_latest {
                kept += 1;
            } else {
                for rel in entry.rels {
                    if !protected.contains(&rel) {
                        out.insert(rel);
                    }
                }
            }
        }
    }
}

struct UntrackedArtifact {
    rel: String,
    mtime_ms: u64,
    bytes: u64,
}

fn collect_untracked_artifacts(
    engine_dir: &Path,
    protected: &BTreeSet<String>,
) -> Vec<UntrackedArtifact> {
    let mut out = Vec::new();
    for profile_dir in discover_profile_dirs(engine_dir) {
        if let Ok(entries) = std::fs::read_dir(profile_dir.join("deps")) {
            for entry in entries.flatten() {
                let path = entry.path();
                if let Some(rel) = rel_forward(engine_dir, &path)
                    && !protected.contains(&rel)
                {
                    out.push(UntrackedArtifact {
                        rel,
                        mtime_ms: mtime_ms(&path),
                        bytes: tree_bytes(&path),
                    });
                }
            }
        }
        if let Ok(entries) = std::fs::read_dir(profile_dir.join("build")) {
            for entry in entries.flatten() {
                let path = entry.path();
                if let Some(rel) = rel_forward(engine_dir, &path)
                    && !protected.contains(&rel)
                {
                    out.push(UntrackedArtifact {
                        rel,
                        mtime_ms: mtime_ms(&path),
                        bytes: tree_bytes(&path),
                    });
                }
            }
        }
    }
    out
}
