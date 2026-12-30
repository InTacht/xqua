//! Immutable per-commit base index cache (`<home>/intel/commits/<key>.json`),
//! LRU sidecars (`<home>/intel/used/<key>`), ranked locks (`31` GC, `32` shard),
//! corrupt recovery, and bounded auto-GC (R1, R11, R14).

use std::{io::Write, path::Path};

use xqua_cas::{
    hash::{canonical_json, hash, hash_bytes, hex_encode, hex_trunc},
    slab::{SLAB_MAGIC, SlabKind, SlabReader, SlabWriter, decode_slab, encode_slab},
};
use xqua_home::{Config, Home};
use xqua_os::{Error, FileMode, Host, LockMode, Result, atomic_write, lock_with, try_lock_with};

use crate::model::{
    BaseIndexFile, BaseIndexPayload, DOMAIN_INTEL_BASE, DOMAIN_INTEL_PAYLOAD, INDEX_SCHEMA,
    MAX_INDEX_FILE_BYTES, PARSER_VERSION,
};

/// Result of loading or building a commit's immutable base index.
#[derive(Clone, Debug)]
pub struct BaseLoad {
    pub file: BaseIndexFile,
    pub cached: bool,
    pub rebuilt_from_corrupt: bool,
}

/// Compute the 32-hex cache key for `(tree_oid, workspace_rel)`.
pub fn base_index_key(tree_oid: &str, workspace_rel: &str) -> String {
    hex_trunc(
        &hash(
            DOMAIN_INTEL_BASE,
            &[
                tree_oid.as_bytes(),
                workspace_rel.as_bytes(),
                b"1",
                PARSER_VERSION.as_bytes(),
            ],
        ),
        16,
    )
}

/// Compute the 64-hex integrity digest of a canonical payload.
pub fn compute_payload_hash(payload: &BaseIndexPayload) -> Result<String> {
    let bytes = canonical_json(payload)?;
    Ok(hex_encode(&hash_bytes(DOMAIN_INTEL_PAYLOAD, &bytes)))
}

/// Load a cached [`BaseIndexFile`] or build it from the immutable commit tree.
///
/// Releases all rank `31`/`32` locks before returning.
#[allow(clippy::too_many_arguments)]
pub fn load_or_build_base<F>(
    home: &Home,
    host: &Host<'_>,
    config: &Config,
    commit_oid: &str,
    tree_oid: &str,
    workspace_rel: &str,
    rebuild: bool,
    build_payload: F,
) -> Result<BaseLoad>
where
    F: FnOnce() -> Result<BaseIndexPayload>,
{
    let key = base_index_key(tree_oid, workspace_rel);

    // R11: caching is disabled when either cap is zero.
    if config.intel_budget_bytes == 0 || config.intel_max_commits == 0 {
        let payload = build_payload()?;
        let payload_hash = compute_payload_hash(&payload)?;
        let file = BaseIndexFile {
            schema: INDEX_SCHEMA,
            parser: PARSER_VERSION.to_string(),
            key,
            commit_oid: commit_oid.to_string(),
            tree_oid: tree_oid.to_string(),
            workspace_rel: workspace_rel.to_string(),
            payload_hash,
            payload,
        };
        return Ok(BaseLoad {
            file,
            cached: false,
            rebuilt_from_corrupt: false,
        });
    }

    let commits_dir = home.path("intel/commits");
    let slabs_dir = home.path("intel/slabs");
    let locks_dir = home.path("intel/locks");
    let used_dir = home.path("intel/used");
    host.fs
        .create_dir_all(&commits_dir)
        .map_err(|e| Error::from_io("intel.index_write", e))?;
    host.fs
        .create_dir_all(&locks_dir)
        .map_err(|e| Error::from_io("intel.index_write", e))?;
    host.fs
        .create_dir_all(&used_dir)
        .map_err(|e| Error::from_io("intel.index_write", e))?;

    let shard = &key[0..2];
    let shard_lock = locks_dir.join(format!("{shard}.lock"));
    let commit_path = commits_dir.join(format!("{key}.json"));
    let slab_path = slabs_dir.join(format!("{key}.slab"));
    let used_path = used_dir.join(&key);

    // Warm read path under rank 32 Shared.
    if !rebuild {
        let guard_32s = lock_with(
            host.fs,
            &shard_lock,
            LockMode::Shared,
            home.lock_deadline_ns(),
            host.clock,
        )?;
        match host.fs.read(&commit_path) {
            Ok(bytes) => {
                if let Ok(file) =
                    validate_base_with_slab(host, &slab_path, &bytes, &key, tree_oid, workspace_rel)
                {
                    // R1: update sidecar under intel/used/<key> (never touch <key>.json).
                    update_used_sidecar(host, &used_path);
                    drop(guard_32s);
                    return Ok(BaseLoad {
                        file,
                        cached: true,
                        rebuilt_from_corrupt: false,
                    });
                }
                // R11: explicitly drop 32s before acquiring 32x for corrupt recovery.
                drop(guard_32s);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                drop(guard_32s);
            }
            Err(_) => {
                drop(guard_32s);
            }
        }
    }

    // Cold build, explicit rebuild, or corrupt recovery under rank 32 Exclusive.
    let guard_32x = lock_with(
        host.fs,
        &shard_lock,
        LockMode::Exclusive,
        home.lock_deadline_ns(),
        host.clock,
    )?;

    let mut saw_corrupt = false;
    if !rebuild {
        // R11: double-checked re-read under 32x in case a peer already built or healed it.
        match host.fs.read(&commit_path) {
            Ok(bytes) => match validate_base_bytes(&bytes, &key, tree_oid, workspace_rel) {
                Ok(file) => {
                    update_used_sidecar(host, &used_path);
                    drop(guard_32x);
                    return Ok(BaseLoad {
                        file,
                        cached: true,
                        rebuilt_from_corrupt: false,
                    });
                }
                Err(_) => {
                    saw_corrupt = true;
                    let _ = host.fs.remove_file(&commit_path);
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                saw_corrupt = true;
                let _ = host.fs.remove_file(&commit_path);
            }
        }
    }

    let payload = build_payload()?;
    let payload_hash = compute_payload_hash(&payload)?;
    let file = BaseIndexFile {
        schema: INDEX_SCHEMA,
        parser: PARSER_VERSION.to_string(),
        key: key.clone(),
        commit_oid: commit_oid.to_string(),
        tree_oid: tree_oid.to_string(),
        workspace_rel: workspace_rel.to_string(),
        payload_hash,
        payload,
    };
    let encoded = canonical_json(&file)?;
    atomic_write(
        host.fs,
        &home.cas_tmp(),
        &commit_path,
        &encoded,
        FileMode::Private,
    )
    .map_err(|e| Error::from_io("intel.index_write", e))?;
    write_base_slab_sidecar(host, home, &slabs_dir, &slab_path, &encoded);
    update_used_sidecar(host, &used_path);

    // Drop rank 32 before entering auto-GC (which acquires 31 -> 32).
    drop(guard_32x);

    maybe_auto_gc(home, host, config, &key);

    Ok(BaseLoad {
        file,
        cached: false,
        rebuilt_from_corrupt: saw_corrupt,
    })
}

/// Validate a raw `<key>.json` payload against size, schema, parser, key, tree,
/// workspace_rel, and canonical `payload_hash`.
pub fn validate_base_bytes(
    bytes: &[u8],
    expected_key: &str,
    expected_tree_oid: &str,
    expected_workspace_rel: &str,
) -> std::result::Result<BaseIndexFile, &'static str> {
    if bytes.len() > MAX_INDEX_FILE_BYTES {
        return Err("index exceeds max size");
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "invalid utf-8")?;
    let file: BaseIndexFile = serde_json::from_str(text).map_err(|_| "invalid json")?;
    if file.schema != INDEX_SCHEMA {
        return Err("schema mismatch");
    }
    if file.parser != PARSER_VERSION {
        return Err("parser mismatch");
    }
    if file.key != expected_key {
        return Err("key mismatch");
    }
    if file.tree_oid != expected_tree_oid {
        return Err("tree_oid mismatch");
    }
    if file.workspace_rel != expected_workspace_rel {
        return Err("workspace_rel mismatch");
    }
    let actual_hash = compute_payload_hash(&file.payload).map_err(|_| "payload hash error")?;
    if actual_hash != file.payload_hash {
        return Err("payload_hash mismatch");
    }
    Ok(file)
}

/// Best-effort sidecar recency update under `<home>/intel/used/<key>` (R1).
fn update_used_sidecar(host: &Host<'_>, used_path: &Path) {
    let stamp = host.clock.wall_ms().to_le_bytes();
    if let Ok(mut writer) = host.fs.create_writer(used_path, FileMode::Private) {
        let _ = writer.write_all(&stamp);
    }
}

/// Non-blocking LRU eviction under rank `31x -> 32x` (R1, R11).
/// Must be called with NO ranked locks held.
fn maybe_auto_gc(home: &Home, host: &Host<'_>, config: &Config, just_written_key: &str) {
    let commits_dir = home.path("intel/commits");
    let used_dir = home.path("intel/used");
    let locks_dir = home.path("intel/locks");

    // Fast pre-check without taking any lock.
    let Ok((pre_count, pre_bytes)) = scan_commit_totals(host, &commits_dir) else {
        return;
    };
    if pre_count <= config.intel_max_commits as usize && pre_bytes <= config.intel_budget_bytes {
        return;
    }

    let gc_lock = locks_dir.join("gc.lock");
    let Ok(Some(guard_31x)) = try_lock_with(host.fs, &gc_lock, LockMode::Exclusive) else {
        return;
    };

    // R11: always re-scan intel/commits/*.json AFTER acquiring 31x.
    let Ok(mut entries) = collect_gc_candidates(host, &commits_dir, &used_dir) else {
        drop(guard_31x);
        return;
    };

    let mut count = entries.len();
    let mut total_bytes: u64 = entries.iter().map(|e| e.size).sum();
    if count <= config.intel_max_commits as usize && total_bytes <= config.intel_budget_bytes {
        drop(guard_31x);
        return;
    }

    // R1: sort by (used_mtime_or_commit_mtime_ms asc, key asc).
    entries.sort_by(|a, b| (a.mtime_ms, &a.key).cmp(&(b.mtime_ms, &b.key)));

    for candidate in entries {
        if count <= config.intel_max_commits as usize && total_bytes <= config.intel_budget_bytes {
            break;
        }
        if candidate.key == just_written_key || candidate.key.len() < 2 {
            continue;
        }
        let shard_lock = locks_dir.join(format!("{}.lock", &candidate.key[0..2]));
        // Strictly ascending rank 31 -> 32, non-blocking try_lock.
        let Ok(Some(guard_32x)) = try_lock_with(host.fs, &shard_lock, LockMode::Exclusive) else {
            continue;
        };
        let commit_path = commits_dir.join(format!("{}.json", candidate.key));
        let slab_path = home
            .path("intel/slabs")
            .join(format!("{}.slab", candidate.key));
        let used_path = used_dir.join(&candidate.key);
        if host.fs.remove_file(&commit_path).is_ok() {
            let _ = host.fs.remove_file(&used_path);
            let _ = host.fs.remove_file(&slab_path);
            count = count.saturating_sub(1);
            total_bytes = total_bytes.saturating_sub(candidate.size);
        }
        drop(guard_32x);
    }

    drop(guard_31x);
}

fn scan_commit_totals(host: &Host<'_>, commits_dir: &Path) -> std::io::Result<(usize, u64)> {
    let entries = host.fs.read_dir(commits_dir)?;
    let mut count = 0usize;
    let mut total = 0u64;
    for entry in entries {
        if entry.is_dir || !entry.name.ends_with(".json") {
            continue;
        }
        if let Ok(meta) = host.fs.metadata(&commits_dir.join(&entry.name)) {
            count += 1;
            total = total.saturating_add(meta.len);
        }
    }
    Ok((count, total))
}

struct GcCandidate {
    key: String,
    size: u64,
    mtime_ms: u64,
}

fn collect_gc_candidates(
    host: &Host<'_>,
    commits_dir: &Path,
    used_dir: &Path,
) -> std::io::Result<Vec<GcCandidate>> {
    let entries = host.fs.read_dir(commits_dir)?;
    let mut out = Vec::new();
    for entry in entries {
        if entry.is_dir {
            continue;
        }
        let Some(key) = entry.name.strip_suffix(".json") else {
            continue;
        };
        let commit_path = commits_dir.join(&entry.name);
        let Ok(commit_meta) = host.fs.metadata(&commit_path) else {
            continue;
        };
        let used_path = used_dir.join(key);
        let mtime_ms = used_mtime_ms(host, &used_path)
            .or(commit_meta.modified_ms)
            .unwrap_or(0);
        out.push(GcCandidate {
            key: key.to_string(),
            size: commit_meta.len,
            mtime_ms,
        });
    }
    Ok(out)
}

fn used_mtime_ms(host: &Host<'_>, used_path: &Path) -> Option<u64> {
    if let Ok(meta) = host.fs.metadata(used_path) {
        if let Some(ms) = meta.modified_ms {
            return Some(ms);
        }
        if let Ok(bytes) = host.fs.read(used_path)
            && bytes.len() == 8
        {
            let arr: [u8; 8] = bytes.try_into().ok()?;
            return Some(u64::from_le_bytes(arr));
        }
    }
    None
}

fn validate_base_with_slab(
    host: &Host<'_>,
    slab_path: &Path,
    json_bytes: &[u8],
    expected_key: &str,
    expected_tree_oid: &str,
    expected_workspace_rel: &str,
) -> std::result::Result<BaseIndexFile, &'static str> {
    if let Ok(slab_bytes) = host.fs.read(slab_path)
        && slab_bytes.starts_with(&SLAB_MAGIC)
        && let Some(body) = decode_slab(&slab_bytes, SlabKind::IntelBase)
    {
        let mut r = SlabReader::new(body);
        if let (Some(expected_hash), Some(raw_json)) = (r.read_bytes(), r.read_bytes())
            && r.is_empty()
            && expected_hash.len() == 32
        {
            let actual_json_hash = hash_bytes("xqua/intel/json/v1", json_bytes);
            if actual_json_hash.as_slice() == expected_hash
                && raw_json == json_bytes
                && let Ok(text) = std::str::from_utf8(raw_json)
                && let Ok(file) = serde_json::from_str::<BaseIndexFile>(text)
                && file.schema == INDEX_SCHEMA
                && file.parser == PARSER_VERSION
                && file.key == expected_key
                && file.tree_oid == expected_tree_oid
                && file.workspace_rel == expected_workspace_rel
            {
                return Ok(file);
            }
        }
    }
    validate_base_bytes(
        json_bytes,
        expected_key,
        expected_tree_oid,
        expected_workspace_rel,
    )
}

fn write_base_slab_sidecar(
    host: &Host<'_>,
    home: &Home,
    slabs_dir: &Path,
    slab_path: &Path,
    json_bytes: &[u8],
) {
    if host.fs.create_dir_all(slabs_dir).is_err() {
        return;
    }
    let json_hash = hash_bytes("xqua/intel/json/v1", json_bytes);
    let mut w = SlabWriter::with_capacity(48 + json_bytes.len());
    w.write_bytes(&json_hash);
    w.write_bytes(json_bytes);
    let slab = encode_slab(SlabKind::IntelBase, &w.into_bytes());
    let _ = atomic_write(
        host.fs,
        &home.cas_tmp(),
        slab_path,
        &slab,
        FileMode::Private,
    );
}
