//! CAS-backed corpus, crash index, and formal certificate GC root management.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::ErrorKind,
    path::{Path, PathBuf},
};

use serde_json::json;
use xqua_cas::{
    BlobKey, Cas, RootId, TreeHash, canonical_json,
    hash::{hash, hex_encode, is_hex64},
};
use xqua_home::Home;
use xqua_os::{Error, FileMode, Fs, Host, LockHandle, LockMode, Result, atomic_write, lock_with};

use crate::model::{
    CorpusEntry, CorpusReport, CrashArtifact, FormalIndex, FormalIndexEntry,
    MAX_CORPUS_ENTRIES_PER_TARGET, MAX_CRASH_ARTIFACTS_PER_TARGET,
    MAX_FORMAL_CERT_ENTRIES_PER_WORKSPACE, MAX_MODEL_CERT_ENTRIES_PER_WORKSPACE,
    MAX_REGRESSION_TAPES_PER_TARGET, ModelIndex, ModelIndexEntry, ProveCorpusIndex, RegressionTape,
};

const CORPUS_SCHEMA: &str = "xqua.prove_corpus.v1";
const FORMAL_INDEX_SCHEMA: &str = "xqua.prove_formal_index.v1";
const MODEL_INDEX_SCHEMA: &str = "xqua.prove_model_index.v1";

/// Compute the 64-hex workspace key for `<home>/prove/{corpus,formal,locks}`.
pub fn workspace_key(fs: &dyn Fs, ws_root: &Path) -> Result<String> {
    let canon = fs
        .canonicalize(ws_root)
        .unwrap_or_else(|_| ws_root.to_path_buf());
    #[cfg(windows)]
    let canon = xqua_os::simplify_windows_verbatim(canon);
    let canon_str = canon.to_string_lossy();
    Ok(hex_encode(&hash(
        "xqua/prove-corpus/v1",
        &[canon_str.as_bytes()],
    )))
}

/// Ensure `<home>/prove/{corpus,formal,model,locks}` exist lazily on existing v2 homes.
pub fn ensure_prove_dirs(home: &Home, host: &Host<'_>) -> Result<()> {
    for rel in ["prove/corpus", "prove/formal", "prove/model", "prove/locks"] {
        host.fs
            .create_dir_all(&home.path(rel))
            .map_err(|e| Error::from_io("prove.dir_create", e))?;
    }
    Ok(())
}

/// Validate that `ws_key` is 64 lowercase hex characters.
pub fn validate_ws_key(ws_key: &str) -> Result<()> {
    if !is_hex64(ws_key) {
        return Err(Error::invariant(
            "prove.corpus_corrupt",
            format!("invalid workspace key {ws_key:?}"),
        ));
    }
    Ok(())
}

/// Sanitize a target name into a safe single-segment file stem.
pub fn target_slug(target: &str) -> Result<String> {
    if target.is_empty()
        || target.len() > 64
        || !target
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(Error::usage(
            "prove.unknown_target",
            format!("invalid prove target name {target:?}"),
        ));
    }
    Ok(target.to_string())
}

fn corpus_ws_dir(home: &Home, ws_key: &str) -> PathBuf {
    home.path("prove/corpus").join(ws_key)
}

fn corpus_target_path(home: &Home, ws_key: &str, target: &str) -> Result<PathBuf> {
    validate_ws_key(ws_key)?;
    let slug = target_slug(target)?;
    Ok(corpus_ws_dir(home, ws_key).join(format!("{slug}.json")))
}

fn formal_index_path(home: &Home, ws_key: &str) -> Result<PathBuf> {
    validate_ws_key(ws_key)?;
    Ok(home.path("prove/formal").join(format!("{ws_key}.json")))
}

fn model_index_path(home: &Home, ws_key: &str) -> Result<PathBuf> {
    validate_ws_key(ws_key)?;
    Ok(home.path("prove/model").join(format!("{ws_key}.json")))
}

fn lock_path(home: &Home, ws_key: &str) -> Result<PathBuf> {
    validate_ws_key(ws_key)?;
    Ok(home.path("prove/locks").join(format!("{ws_key}.lock")))
}

/// Acquire the exclusive rank-18 workspace lock (`prove/locks/<ws_key>.lock`).
pub fn acquire_prove_lock<'a>(
    home: &Home,
    host: &'a Host<'a>,
    ws_key: &str,
) -> Result<Box<dyn LockHandle>> {
    ensure_prove_dirs(home, host)?;
    let path = lock_path(home, ws_key)?;
    let deadline = home
        .renew_lock_deadline(host.clock.mono_ns())
        .lock_deadline_ns();
    lock_with(host.fs, &path, LockMode::Exclusive, deadline, host.clock)
}

fn read_corpus_file(
    fs: &dyn Fs,
    path: &Path,
    ws_key: &str,
    expected_target: Option<&str>,
    now_ms: u64,
) -> Result<ProveCorpusIndex> {
    let bytes = match fs.read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let target = expected_target.unwrap_or_default().to_string();
            return Ok(ProveCorpusIndex::empty(ws_key, target, now_ms));
        }
        Err(e) => return Err(Error::from_io("prove.corpus_read", e)),
    };
    let index: ProveCorpusIndex = serde_json::from_slice(&bytes).map_err(|e| {
        Error::invariant(
            "prove.corpus_corrupt",
            format!("corrupt corpus index {}: {e}", path.display()),
        )
    })?;
    if index.schema != CORPUS_SCHEMA
        || index.v != 1
        || index.ws_key != ws_key
        || expected_target.is_some_and(|t| index.target != t)
    {
        return Err(Error::invariant(
            "prove.corpus_corrupt",
            format!(
                "corpus index {} has invalid schema or workspace mismatch",
                path.display()
            ),
        ));
    }
    validate_corpus_index(&index)?;
    Ok(index)
}

fn validate_corpus_index(index: &ProveCorpusIndex) -> Result<()> {
    for entry in &index.entries {
        BlobKey::parse(&entry.blob_key).map_err(|_| {
            Error::invariant(
                "prove.corpus_corrupt",
                format!("corpus entry has invalid blob key {:?}", entry.blob_key),
            )
        })?;
    }
    for crash in &index.crashes {
        BlobKey::parse(&crash.raw_blob).map_err(|_| {
            Error::invariant(
                "prove.corpus_corrupt",
                format!("crash {:?} has invalid raw_blob", crash.crash_id),
            )
        })?;
        BlobKey::parse(&crash.minimized_blob).map_err(|_| {
            Error::invariant(
                "prove.corpus_corrupt",
                format!("crash {:?} has invalid minimized_blob", crash.crash_id),
            )
        })?;
    }
    for tape in &index.regression_tapes {
        BlobKey::parse(&tape.blob_key).map_err(|_| {
            Error::invariant(
                "prove.corpus_corrupt",
                format!(
                    "regression tape {:?} has invalid blob key {:?}",
                    tape.tape_id, tape.blob_key
                ),
            )
        })?;
    }
    Ok(())
}

/// Load a target's [`ProveCorpusIndex`] (returns an empty index when absent; errors on corrupt JSON).
pub fn load_corpus_index(
    home: &Home,
    host: &Host<'_>,
    ws_key: &str,
    target: &str,
) -> Result<ProveCorpusIndex> {
    let path = corpus_target_path(home, ws_key, target)?;
    read_corpus_file(host.fs, &path, ws_key, Some(target), host.clock.wall_ms())
}

/// Load all [`ProveCorpusIndex`] files for `ws_key`, sorted by target name.
pub fn load_all_corpus_indexes(
    home: &Home,
    host: &Host<'_>,
    ws_key: &str,
) -> Result<Vec<ProveCorpusIndex>> {
    validate_ws_key(ws_key)?;
    let dir = corpus_ws_dir(home, ws_key);
    let entries = match host.fs.read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(Error::from_io("prove.corpus_read", e)),
    };
    let mut out = Vec::new();
    for entry in entries {
        if entry.is_dir || !entry.name.ends_with(".json") {
            continue;
        }
        let path = dir.join(&entry.name);
        let idx = read_corpus_file(host.fs, &path, ws_key, None, host.clock.wall_ms())?;
        out.push(idx);
    }
    out.sort_by(|a, b| a.target.cmp(&b.target));
    Ok(out)
}

/// Apply deterministic cap eviction on `entries` (`MAX_CORPUS_ENTRIES_PER_TARGET`).
pub fn enforce_corpus_cap(entries: &mut Vec<CorpusEntry>) {
    let mut dedup: BTreeMap<String, CorpusEntry> = BTreeMap::new();
    for entry in entries.drain(..) {
        dedup
            .entry(entry.blob_key.clone())
            .and_modify(|existing| {
                existing.declared_seed |= entry.declared_seed;
                if entry.added_at_ms < existing.added_at_ms {
                    existing.added_at_ms = entry.added_at_ms;
                }
            })
            .or_insert(entry);
    }
    let mut list: Vec<CorpusEntry> = dedup.into_values().collect();
    if list.len() > MAX_CORPUS_ENTRIES_PER_TARGET {
        // Evict oldest non-declared-seed entries first (`added_at_ms` ascending, tie-break `blob_key`).
        list.sort_by(|a, b| {
            (a.declared_seed, a.added_at_ms, &a.blob_key).cmp(&(
                b.declared_seed,
                b.added_at_ms,
                &b.blob_key,
            ))
        });
        let drop_count = list.len() - MAX_CORPUS_ENTRIES_PER_TARGET;
        list.drain(0..drop_count);
    }
    list.sort_by(|a, b| (&a.added_at_ms, &a.blob_key).cmp(&(&b.added_at_ms, &b.blob_key)));
    *entries = list;
}

/// Apply deterministic cap eviction on `crashes` (`MAX_CRASH_ARTIFACTS_PER_TARGET`).
pub fn enforce_crash_cap(crashes: &mut Vec<CrashArtifact>) {
    let mut dedup: BTreeMap<String, CrashArtifact> = BTreeMap::new();
    for crash in crashes.drain(..) {
        let key = format!("{}:{}", crash.minimized_blob, crash.failure_sig);
        dedup
            .entry(key)
            .and_modify(|existing| {
                if existing.promoted_path.is_none() && crash.promoted_path.is_some() {
                    existing.promoted_path = crash.promoted_path.clone();
                }
            })
            .or_insert(crash);
    }
    let mut list: Vec<CrashArtifact> = dedup.into_values().collect();
    if list.len() > MAX_CRASH_ARTIFACTS_PER_TARGET {
        // Evict oldest promoted crash first (`promoted_path.is_none()` false < true), then oldest unpromoted crash.
        list.sort_by(|a, b| {
            (a.promoted_path.is_none(), a.added_at_ms, &a.minimized_blob).cmp(&(
                b.promoted_path.is_none(),
                b.added_at_ms,
                &b.minimized_blob,
            ))
        });
        let drop_count = list.len() - MAX_CRASH_ARTIFACTS_PER_TARGET;
        list.drain(0..drop_count);
    }
    list.sort_by(|a, b| (&a.added_at_ms, &a.crash_id).cmp(&(&b.added_at_ms, &b.crash_id)));
    *crashes = list;
}

/// Apply deterministic cap eviction on `tapes` (`MAX_REGRESSION_TAPES_PER_TARGET`).
/// Deduplicates by `blob_key` (keeping newest `last_verified_ms`) and evicts oldest
/// `added_at_ms` (tie-break `blob_key`).
pub fn enforce_regression_tape_cap(tapes: &mut Vec<RegressionTape>) {
    let mut dedup: BTreeMap<String, RegressionTape> = BTreeMap::new();
    for tape in tapes.drain(..) {
        dedup
            .entry(tape.blob_key.clone())
            .and_modify(|existing| {
                if tape.last_verified_ms >= existing.last_verified_ms {
                    let earliest_added = existing.added_at_ms.min(tape.added_at_ms);
                    *existing = tape.clone();
                    existing.added_at_ms = earliest_added;
                } else {
                    existing.added_at_ms = existing.added_at_ms.min(tape.added_at_ms);
                }
            })
            .or_insert(tape);
    }
    let mut list: Vec<RegressionTape> = dedup.into_values().collect();
    if list.len() > MAX_REGRESSION_TAPES_PER_TARGET {
        list.sort_by(|a, b| (&a.added_at_ms, &a.blob_key).cmp(&(&b.added_at_ms, &b.blob_key)));
        let drop_count = list.len() - MAX_REGRESSION_TAPES_PER_TARGET;
        list.drain(0..drop_count);
    }
    list.sort_by(|a, b| (&a.added_at_ms, &a.blob_key).cmp(&(&b.added_at_ms, &b.blob_key)));
    *tapes = list;
}

fn build_blob_tree(cas: &Cas<'_>, blobs: &BTreeMap<String, u64>) -> Result<Option<TreeHash>> {
    if blobs.is_empty() {
        return Ok(None);
    }
    let entries: Vec<serde_json::Value> = blobs
        .iter()
        .map(|(blob_key, size)| {
            json!({
                "path": format!("blobs/{blob_key}"),
                "kind": "file",
                "size": *size,
                "blob": blob_key,
                "exec": false,
            })
        })
        .collect();
    let manifest = canonical_json(&json!({"v": 1, "entries": entries}))?;
    Ok(Some(cas.put_tree(&manifest)?))
}

fn collect_all_corpus_blobs(indexes: &[ProveCorpusIndex]) -> BTreeMap<String, u64> {
    let mut blobs = BTreeMap::new();
    for index in indexes {
        for entry in &index.entries {
            blobs
                .entry(entry.blob_key.clone())
                .or_insert(entry.size_bytes);
        }
        for crash in &index.crashes {
            blobs
                .entry(crash.raw_blob.clone())
                .or_insert(crash.raw_size);
            blobs
                .entry(crash.minimized_blob.clone())
                .or_insert(crash.minimized_size);
        }
        for tape in &index.regression_tapes {
            blobs
                .entry(tape.blob_key.clone())
                .or_insert(tape.size_bytes);
        }
    }
    blobs
}

fn pin_corpus_indexes(
    home: &Home,
    host: &Host<'_>,
    ws_key: &str,
    updated: Option<&mut ProveCorpusIndex>,
) -> Result<Option<String>> {
    let mut all = load_all_corpus_indexes(home, host, ws_key)?;
    if let Some(ref updated_idx) = updated {
        if let Some(slot) = all.iter_mut().find(|i| i.target == updated_idx.target) {
            *slot = (*updated_idx).clone();
        } else {
            all.push((*updated_idx).clone());
        }
    }
    let cas = Cas::new(home, host);
    let blobs = collect_all_corpus_blobs(&all);
    let tree = build_blob_tree(&cas, &blobs)?;
    let tree_hex = tree.as_ref().map(|t| t.as_str().to_string());
    if let Some(updated_idx) = updated {
        updated_idx.tree_hash = tree_hex.clone();
        let target_path = corpus_target_path(home, ws_key, &updated_idx.target)?;
        host.fs
            .create_dir_all(&corpus_ws_dir(home, ws_key))
            .map_err(|e| Error::from_io("prove.corpus_dir", e))?;
        let encoded = serde_json::to_vec_pretty(updated_idx)
            .map_err(|e| Error::operational("prove.corpus_encode", e.to_string()))?;
        atomic_write(
            host.fs,
            &home.cas_tmp(),
            &target_path,
            &encoded,
            FileMode::Private,
        )
        .map_err(|e| Error::from_io("prove.corpus_write", e))?;
    }
    let root_id = RootId::parse(format!("prove-corpus-{ws_key}"))?;
    match tree {
        Some(t) => cas.retain_trees(&root_id, &[t])?,
        None => cas.retain_trees(&root_id, &[])?,
    }
    Ok(tree_hex)
}

/// Commit new corpus seeds and crash artifacts for `target` under the rank-18 workspace lock,
/// packing all workspace corpus blobs into CAS and pinning `state/roots/prove-corpus-<ws_key>`.
pub fn commit_fuzz_target(
    home: &Home,
    host: &Host<'_>,
    ws_key: &str,
    target: &str,
    new_entries: Vec<CorpusEntry>,
    new_crashes: Vec<CrashArtifact>,
) -> Result<ProveCorpusIndex> {
    commit_fuzz_target_with_tapes(
        home,
        host,
        ws_key,
        target,
        new_entries,
        new_crashes,
        None,
        Vec::new(),
        None,
    )
}

/// Commit corpus seeds, open crash artifacts, and 64-entry regression tapes for `target`
/// atomically under the rank-18 workspace lock.
#[allow(clippy::too_many_arguments)]
pub fn commit_fuzz_target_with_tapes(
    home: &Home,
    host: &Host<'_>,
    ws_key: &str,
    target: &str,
    new_entries: Vec<CorpusEntry>,
    new_crashes: Vec<CrashArtifact>,
    replace_crashes: Option<Vec<CrashArtifact>>,
    new_tapes: Vec<RegressionTape>,
    replace_tapes: Option<Vec<RegressionTape>>,
) -> Result<ProveCorpusIndex> {
    let lock = acquire_prove_lock(home, host, ws_key)?;
    let mut index = load_corpus_index(home, host, ws_key, target)?;
    index.entries.extend(new_entries);
    if let Some(crashes) = replace_crashes {
        index.crashes = crashes;
    }
    index.crashes.extend(new_crashes);
    if let Some(tapes) = replace_tapes {
        index.regression_tapes = tapes;
    }
    index.regression_tapes.extend(new_tapes);
    enforce_corpus_cap(&mut index.entries);
    enforce_crash_cap(&mut index.crashes);
    enforce_regression_tape_cap(&mut index.regression_tapes);
    index.updated_at_ms = host.clock.wall_ms();
    let _tree = pin_corpus_indexes(home, host, ws_key, Some(&mut index))?;
    drop(lock);
    Ok(index)
}

/// Update `promoted_path` for `crash_id` under the rank-18 workspace lock.
pub fn mark_crash_promoted(
    home: &Home,
    host: &Host<'_>,
    ws_key: &str,
    target: &str,
    crash_id: &str,
    promoted_path: &str,
) -> Result<()> {
    let lock = acquire_prove_lock(home, host, ws_key)?;
    let mut index = load_corpus_index(home, host, ws_key, target)?;
    if let Some(crash) = index.crashes.iter_mut().find(|c| c.crash_id == crash_id) {
        crash.promoted_path = Some(promoted_path.to_string());
    }
    index.updated_at_ms = host.clock.wall_ms();
    let target_path = corpus_target_path(home, ws_key, target)?;
    host.fs
        .create_dir_all(&corpus_ws_dir(home, ws_key))
        .map_err(|e| Error::from_io("prove.corpus_dir", e))?;
    let encoded = serde_json::to_vec_pretty(&index)
        .map_err(|e| Error::operational("prove.corpus_encode", e.to_string()))?;
    atomic_write(
        host.fs,
        &home.cas_tmp(),
        &target_path,
        &encoded,
        FileMode::Private,
    )
    .map_err(|e| Error::from_io("prove.corpus_write", e))?;
    drop(lock);
    Ok(())
}

/// Load the workspace formal certificate index (`<home>/prove/formal/<ws_key>.json`).
pub fn load_formal_index(home: &Home, host: &Host<'_>, ws_key: &str) -> Result<FormalIndex> {
    let path = formal_index_path(home, ws_key)?;
    let bytes = match host.fs.read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Ok(FormalIndex::empty(ws_key, host.clock.wall_ms()));
        }
        Err(e) => return Err(Error::from_io("prove.formal_index_read", e)),
    };
    let index: FormalIndex = serde_json::from_slice(&bytes).map_err(|e| {
        Error::invariant(
            "prove.corpus_corrupt",
            format!("corrupt formal index {}: {e}", path.display()),
        )
    })?;
    if index.schema != FORMAL_INDEX_SCHEMA || index.v != 1 || index.ws_key != ws_key {
        return Err(Error::invariant(
            "prove.corpus_corrupt",
            format!(
                "formal index {} has invalid schema or workspace mismatch",
                path.display()
            ),
        ));
    }
    for entry in &index.entries {
        TreeHash::parse(&entry.olean_tree).map_err(|_| {
            Error::invariant(
                "prove.corpus_corrupt",
                format!("formal index entry {:?} has invalid olean_tree", entry.key),
            )
        })?;
    }
    Ok(index)
}

/// Record a verified Lean certificate's blobs and `.olean` tree under the rank-18 lock
/// and pin them via `Cas::retain_trees` (`state/roots/prove-formal-<ws_key>`).
pub fn record_formal_certificate(
    home: &Home,
    host: &Host<'_>,
    ws_key: &str,
    entry: FormalIndexEntry,
) -> Result<FormalIndex> {
    let lock = acquire_prove_lock(home, host, ws_key)?;
    let mut index = load_formal_index(home, host, ws_key)?;

    let mut dedup: BTreeMap<String, FormalIndexEntry> = BTreeMap::new();
    for existing in index.entries.drain(..) {
        dedup.insert(existing.key.clone(), existing);
    }
    dedup.insert(entry.key.clone(), entry);
    let mut entries: Vec<FormalIndexEntry> = dedup.into_values().collect();
    if entries.len() > MAX_FORMAL_CERT_ENTRIES_PER_WORKSPACE {
        entries.sort_by(|a, b| (&a.created_at_ms, &a.key).cmp(&(&b.created_at_ms, &b.key)));
        let drop_count = entries.len() - MAX_FORMAL_CERT_ENTRIES_PER_WORKSPACE;
        entries.drain(0..drop_count);
    }
    entries.sort_by(|a, b| (&a.created_at_ms, &a.key).cmp(&(&b.created_at_ms, &b.key)));
    index.entries = entries;
    index.updated_at_ms = host.clock.wall_ms();

    let cas = Cas::new(home, host);
    let mut blobs: BTreeMap<String, u64> = BTreeMap::new();
    let mut trees: BTreeSet<TreeHash> = BTreeSet::new();
    for item in &index.entries {
        trees.insert(TreeHash::parse(&item.olean_tree)?);
        for (blob, size) in [
            (&item.audit_blob, item.audit_size),
            (&item.log_blob, item.log_size),
            (&item.read_patch_blob, item.read_patch_size),
        ] {
            if !blob.is_empty() {
                BlobKey::parse(blob)?;
                blobs.entry(blob.clone()).or_insert(size);
            }
        }
    }
    let meta_tree = build_blob_tree(&cas, &blobs)?;
    index.tree_hash = meta_tree.as_ref().map(|t| t.as_str().to_string());
    if let Some(t) = meta_tree {
        trees.insert(t);
    }

    let path = formal_index_path(home, ws_key)?;
    let encoded = serde_json::to_vec_pretty(&index)
        .map_err(|e| Error::operational("prove.formal_index_encode", e.to_string()))?;
    atomic_write(host.fs, &home.cas_tmp(), &path, &encoded, FileMode::Private)
        .map_err(|e| Error::from_io("prove.formal_index_write", e))?;

    let root_id = RootId::parse(format!("prove-formal-{ws_key}"))?;
    let tree_vec: Vec<TreeHash> = trees.into_iter().collect();
    cas.retain_trees(&root_id, &tree_vec)?;
    drop(lock);
    Ok(index)
}

/// Load the workspace model certificate index (`<home>/prove/model/<ws_key>.json`).
pub fn load_model_index(home: &Home, host: &Host<'_>, ws_key: &str) -> Result<ModelIndex> {
    let path = model_index_path(home, ws_key)?;
    let bytes = match host.fs.read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Ok(ModelIndex::empty(ws_key, host.clock.wall_ms()));
        }
        Err(e) => return Err(Error::from_io("prove.model_index_read", e)),
    };
    let index: ModelIndex = serde_json::from_slice(&bytes).map_err(|e| {
        Error::invariant(
            "prove.corpus_corrupt",
            format!("corrupt model index {}: {e}", path.display()),
        )
    })?;
    if index.schema != MODEL_INDEX_SCHEMA || index.v != 1 || index.ws_key != ws_key {
        return Err(Error::invariant(
            "prove.corpus_corrupt",
            format!(
                "model index {} has invalid schema or workspace mismatch",
                path.display()
            ),
        ));
    }
    for entry in &index.entries {
        if let Some(trace) = &entry.trace_blob {
            BlobKey::parse(trace).map_err(|_| {
                Error::invariant(
                    "prove.corpus_corrupt",
                    format!("model index entry {:?} has invalid trace_blob", entry.key),
                )
            })?;
        }
        if !entry.read_patch_blob.is_empty() {
            BlobKey::parse(&entry.read_patch_blob).map_err(|_| {
                Error::invariant(
                    "prove.corpus_corrupt",
                    format!(
                        "model index entry {:?} has invalid read_patch_blob",
                        entry.key
                    ),
                )
            })?;
        }
    }
    Ok(index)
}

/// Record a bounded model certificate's blobs under the rank-18 workspace lock and pin
/// them via `Cas::retain_trees` (`state/roots/prove-model-<ws_key>`).
pub fn record_model_certificate(
    home: &Home,
    host: &Host<'_>,
    ws_key: &str,
    entry: ModelIndexEntry,
) -> Result<ModelIndex> {
    let lock = acquire_prove_lock(home, host, ws_key)?;
    let mut index = load_model_index(home, host, ws_key)?;

    let mut dedup: BTreeMap<String, ModelIndexEntry> = BTreeMap::new();
    for existing in index.entries.drain(..) {
        dedup.insert(existing.key.clone(), existing);
    }
    dedup.insert(entry.key.clone(), entry);
    let mut entries: Vec<ModelIndexEntry> = dedup.into_values().collect();
    if entries.len() > MAX_MODEL_CERT_ENTRIES_PER_WORKSPACE {
        entries.sort_by(|a, b| (&a.created_at_ms, &a.key).cmp(&(&b.created_at_ms, &b.key)));
        let drop_count = entries.len() - MAX_MODEL_CERT_ENTRIES_PER_WORKSPACE;
        entries.drain(0..drop_count);
    }
    entries.sort_by(|a, b| (&a.created_at_ms, &a.key).cmp(&(&b.created_at_ms, &b.key)));
    index.entries = entries;
    index.updated_at_ms = host.clock.wall_ms();

    let cas = Cas::new(home, host);
    let mut blobs: BTreeMap<String, u64> = BTreeMap::new();
    for item in &index.entries {
        if let Some(trace) = &item.trace_blob
            && !trace.is_empty()
        {
            BlobKey::parse(trace)?;
            blobs.entry(trace.clone()).or_insert(item.trace_size);
        }
        if !item.read_patch_blob.is_empty() {
            BlobKey::parse(&item.read_patch_blob)?;
            blobs
                .entry(item.read_patch_blob.clone())
                .or_insert(item.read_patch_size);
        }
    }
    let meta_tree = build_blob_tree(&cas, &blobs)?;
    index.tree_hash = meta_tree.as_ref().map(|t| t.as_str().to_string());

    let path = model_index_path(home, ws_key)?;
    let encoded = serde_json::to_vec_pretty(&index)
        .map_err(|e| Error::operational("prove.model_index_encode", e.to_string()))?;
    atomic_write(host.fs, &home.cas_tmp(), &path, &encoded, FileMode::Private)
        .map_err(|e| Error::from_io("prove.model_index_write", e))?;

    let root_id = RootId::parse(format!("prove-model-{ws_key}"))?;
    match meta_tree {
        Some(t) => cas.retain_trees(&root_id, &[t])?,
        None => cas.retain_trees(&root_id, &[])?,
    }
    drop(lock);
    Ok(index)
}

/// Execute `xqua prove corpus <ls|clean> [--target <NAME>]`.
pub fn run_corpus_command(
    home: &Home,
    host: &Host<'_>,
    ws_key: &str,
    action: crate::model::CorpusSubcommand,
    target: Option<&str>,
    declared_fuzz_targets: &[String],
) -> Result<CorpusReport> {
    match action {
        crate::model::CorpusSubcommand::Ls => {
            let targets = if let Some(name) = target {
                let path = corpus_target_path(home, ws_key, name)?;
                if host.fs.metadata(&path).is_err() {
                    if !declared_fuzz_targets.iter().any(|t| t == name) {
                        return Err(Error::usage(
                            "prove.unknown_target",
                            format!("unknown fuzz target {name:?}"),
                        ));
                    }
                    Vec::new()
                } else {
                    vec![load_corpus_index(home, host, ws_key, name)?]
                }
            } else {
                load_all_corpus_indexes(home, host, ws_key)?
            };
            Ok(CorpusReport {
                action: "ls".to_string(),
                ws_key: ws_key.to_string(),
                targets,
                cleaned_targets: Vec::new(),
            })
        }
        crate::model::CorpusSubcommand::Clean => {
            let lock = acquire_prove_lock(home, host, ws_key)?;
            let mut cleaned_targets = Vec::new();
            if let Some(name) = target {
                let path = corpus_target_path(home, ws_key, name)?;
                if host.fs.metadata(&path).is_err() {
                    if !declared_fuzz_targets.iter().any(|t| t == name) {
                        drop(lock);
                        return Err(Error::usage(
                            "prove.unknown_target",
                            format!("unknown fuzz target {name:?}"),
                        ));
                    }
                } else {
                    host.fs
                        .remove_file(&path)
                        .map_err(|e| Error::from_io("prove.corpus_clean", e))?;
                    cleaned_targets.push(name.to_string());
                }
            } else {
                let existing = load_all_corpus_indexes(home, host, ws_key)?;
                for idx in existing {
                    let path = corpus_target_path(home, ws_key, &idx.target)?;
                    match host.fs.remove_file(&path) {
                        Ok(()) => cleaned_targets.push(idx.target),
                        Err(e) if e.kind() == ErrorKind::NotFound => {}
                        Err(e) => {
                            drop(lock);
                            return Err(Error::from_io("prove.corpus_clean", e));
                        }
                    }
                }
            }
            let _ = pin_corpus_indexes(home, host, ws_key, None)?;
            drop(lock);
            Ok(CorpusReport {
                action: "clean".to_string(),
                ws_key: ws_key.to_string(),
                targets: Vec::new(),
                cleaned_targets,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{collect_all_corpus_blobs, enforce_regression_tape_cap};
    use crate::model::{MAX_REGRESSION_TAPES_PER_TARGET, ProveCorpusIndex, RegressionTape};

    #[test]
    fn regression_tape_cap_dedups_and_evicts_oldest() {
        let mut tapes = Vec::new();
        for i in 0..70u64 {
            tapes.push(RegressionTape {
                tape_id: format!("t{i:02}"),
                blob_key: format!("{i:064x}"),
                size_bytes: 10 + i,
                original_failure_sig: "panic".to_string(),
                added_at_ms: 1_000 + i,
                last_verified_ms: 2_000 + i,
            });
        }
        // Duplicate blob_key for i=5 with newer last_verified_ms.
        tapes.push(RegressionTape {
            tape_id: "t05-new".to_string(),
            blob_key: format!("{:064x}", 5u64),
            size_bytes: 15,
            original_failure_sig: "panic-new".to_string(),
            added_at_ms: 9_999,
            last_verified_ms: 8_888,
        });

        enforce_regression_tape_cap(&mut tapes);
        assert_eq!(tapes.len(), MAX_REGRESSION_TAPES_PER_TARGET);
        // Oldest 6 (0..=5) evicted; 6..=69 retained.
        assert_eq!(tapes[0].blob_key, format!("{:064x}", 6u64));
        assert_eq!(tapes.last().unwrap().blob_key, format!("{:064x}", 69u64));
    }

    #[test]
    fn collect_all_corpus_blobs_includes_regression_tapes() {
        let mut idx = ProveCorpusIndex::empty("a".repeat(64), "fuzz_one", 1);
        idx.regression_tapes.push(RegressionTape {
            tape_id: "t1".to_string(),
            blob_key: "b".repeat(64),
            size_bytes: 42,
            original_failure_sig: "sig".to_string(),
            added_at_ms: 1,
            last_verified_ms: 2,
        });
        let blobs = collect_all_corpus_blobs(&[idx]);
        assert_eq!(blobs.get(&"b".repeat(64)), Some(&42));
    }
}
