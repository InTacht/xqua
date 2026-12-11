//! The cargo directory source, one per `Cargo.lock` digest.
//!
//! ```text
//! <home>/build/vendor/dirs/<vendor_id>/          0755, only what is listed here
//!     .xqua-vendor.json                          0644, written last
//!     <name>-<version>/                          0755, files 0644 or 0755
//!         .cargo-checksum.json                   0644
//! <home>/build/vendor/staging/<vendor_id>/       0700 while being written
//! <home>/build/vendor/locks/<vendor_id>.lock     rank 21
//! <home>/build/vendor/used/<vendor_id>           last use and byte size
//! ```
//!
//! Every gate run re-hashes the whole directory before cargo starts, because
//! cargo checks per-file checksums only when it compiles a package. A dev run
//! may accept it through the stat cache of [`crate::vendor_stat`] instead; any
//! stat mismatch falls back to the full rehash. A directory that fails
//! verification is moved to trash under the exclusive lock and
//! rematerialized; it is never repaired in place.
//!
//! `ceiling: vendor_dir write protection relies on Landlock RO under
//! sandbox=auto|require; under sandbox=off or non-Landlock kernels, 0644/0755
//! permits same-UID writes caught and repaired on next verify (gate or
//! stat-miss), revisit: read-only bind mount or separate UID`.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use xqua_cas::{
    BlobKey, Cas, RootConfirm, RootId, canonical_json,
    hash::{hash, hex_encode},
};
use xqua_fetch::LockedTree;
use xqua_home::Home;
use xqua_os::{Error, FileMode, Host, LockHandle, LockMode, Result, atomic_write, lock_with};

use crate::{Note, Purpose, trash, vendor_stat};

/// The marker file name at the vendor dir root.
pub(crate) const MARKER: &str = ".xqua-vendor.json";
const ROUNDS: usize = 3;

/// A verified vendor dir held shared (rank 21) for the whole run. Its fields
/// stay private to the bridge; dropping it releases the lock.
pub struct VendorHold {
    /// Held for its drop; never read.
    pub(crate) _lock: Box<dyn LockHandle>,
    pub(crate) files_digest: String,
    pub(crate) bytes: u64,
    /// Wall time of the verification, in milliseconds.
    pub(crate) verify_ms: u64,
    /// How the directory was verified.
    pub(crate) verify: Verify,
}

/// How a run verifies the vendor dir.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verify {
    /// Rehash every file (gates, and any dev run whose stat check failed).
    Full,
    /// Accepted from the dev stat cache.
    Stat,
}

impl Verify {
    /// `full` or `stat`.
    pub fn as_str(self) -> &'static str {
        match self {
            Verify::Full => "full",
            Verify::Stat => "stat",
        }
    }
}

impl VendorHold {
    /// The verified `files_digest`.
    pub fn files_digest(&self) -> &str {
        &self.files_digest
    }

    /// Summed file bytes of the verified dir.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Wall milliseconds the verification took.
    pub fn verify_ms(&self) -> u64 {
        self.verify_ms
    }

    /// How the directory was verified.
    pub fn verify(&self) -> Verify {
        self.verify
    }

    /// Record this use for budget eviction, then release rank 21.
    pub fn finish(self, host: &Host<'_>, home: &Home, vendor_id: &str) -> Result<()> {
        touch_used(host, home, vendor_id, self.bytes)
    }
}

/// Which vendor phase is reporting progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VendorPhase {
    /// Full file-hash verification (`walk` in `verify_files`).
    Verifying,
    /// Fresh staging materialization (`materialize`).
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

/// Verify or materialize the vendor dir for `inputs` and hold it shared
/// (rank 21), deferring the `state/roots` directory confirm when the root
/// bytes already match (the confirm overlaps the run).
pub fn hold_vendor_deferred(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    inputs: &crate::PlanInputs,
    purpose: Purpose,
    notes: &mut Vec<Note>,
) -> Result<(VendorHold, RootConfirm)> {
    hold_vendor_deferred_with_progress(host, home, cas, inputs, purpose, notes, None)
}

/// [`hold_vendor_deferred`] with an optional progress callback invoked during
/// full verification or materialization.
pub fn hold_vendor_deferred_with_progress(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    inputs: &crate::PlanInputs,
    purpose: Purpose,
    notes: &mut Vec<Note>,
    on_progress: Option<VendorProgressCb<'_>>,
) -> Result<(VendorHold, RootConfirm)> {
    let (hold, confirm) = ensure_inner(
        host,
        home,
        cas,
        &inputs.vendor_id,
        &inputs.trees,
        purpose,
        notes,
        true,
        on_progress,
    )?;
    let confirm = confirm
        .ok_or_else(|| Error::invariant("cas.root_write", "deferred retain returned no confirm"))?;
    Ok((hold, confirm))
}

/// Verify or materialize the vendor dir for `inputs` and hold it shared
/// (rank 21). The bridge vendor protocol, with the dev stat cache for a dev run.
pub fn hold_vendor(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    inputs: &crate::PlanInputs,
    purpose: Purpose,
    notes: &mut Vec<Note>,
) -> Result<VendorHold> {
    ensure(
        host,
        home,
        cas,
        &inputs.vendor_id,
        &inputs.trees,
        purpose,
        notes,
    )
}

/// The vendor dir for one id.
pub(crate) fn dir(home: &Home, vendor_id: &str) -> PathBuf {
    home.path("build/vendor/dirs").join(vendor_id)
}

fn staging(home: &Home, vendor_id: &str) -> PathBuf {
    home.path("build/vendor/staging").join(vendor_id)
}

pub(crate) fn root_id(vendor_id: &str) -> Result<RootId> {
    RootId::parse(format!("vendor-{vendor_id}"))
}

fn step(host: &Host<'_>, point: &str) -> Result<()> {
    host.fp
        .check(&format!("vendor.{point}"))
        .map_err(Error::from_fault)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// The marker format. Version 3 uses `0644`/`0755` modes and folds every
/// directory's mode into the digest; older markers never verify, so their
/// directories are rematerialized.
pub(crate) const MARKER_VERSION: u64 = 3;
/// Mode of every directory below the top.
const DIR_MODE: u32 = 0o755;
/// Mode of every non-executable vendored file and metadata file.
const FILE_MODE: u32 = 0o644;
/// Mode of every executable vendored file.
const EXEC_FILE_MODE: u32 = 0o755;

/// One vendored file: relative path, permission bits, sha256 hex.
pub(crate) type FileEntry = (String, u32, String);
/// One vendored directory below the top: relative path, permission bits.
pub(crate) type DirEntryMode = (String, u32);

/// The 64 hex `files_digest`: `u32_le(count)` and `(relative path, mode,
/// sha256)` per file, then `u32_le(count)` and `(relative path, mode)` per
/// directory below the top, each list sorted by path bytes.
pub(crate) fn files_digest(files: &[FileEntry], dirs: &[DirEntryMode]) -> String {
    let mut files: Vec<&FileEntry> = files.iter().collect();
    files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut dirs: Vec<&DirEntryMode> = dirs.iter().collect();
    dirs.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let file_count = (files.len() as u32).to_le_bytes();
    let dir_count = (dirs.len() as u32).to_le_bytes();
    let file_modes: Vec<String> = files
        .iter()
        .map(|(_, mode, _)| format!("{mode:04o}"))
        .collect();
    let dir_modes: Vec<String> = dirs.iter().map(|(_, mode)| format!("{mode:04o}")).collect();
    let mut fields: Vec<&[u8]> = vec![&file_count];
    for ((path, _, sha), mode) in files.iter().zip(&file_modes) {
        fields.push(path.as_bytes());
        fields.push(mode.as_bytes());
        fields.push(sha.as_bytes());
    }
    fields.push(&dir_count);
    for ((path, _), mode) in dirs.iter().zip(&dir_modes) {
        fields.push(path.as_bytes());
        fields.push(mode.as_bytes());
    }
    hex_encode(&hash("xqua/vendor-files/v2", &fields))
}

/// What `walk` found below the top: files except the root marker, every
/// directory, the summed file size, and whether every mode is one the
/// materializer writes (directories 0755, files 0644 or 0755).
struct Walked {
    files: Vec<FileEntry>,
    dirs: Vec<DirEntryMode>,
    bytes: u64,
    modes_ok: bool,
}

fn walk(host: &Host<'_>, top: &Path, on_progress: Option<VendorProgressCb<'_>>) -> Result<Walked> {
    let read = |e: std::io::Error| Error::from_io("vendor.read", e);
    let mut found = Walked {
        files: Vec::new(),
        dirs: Vec::new(),
        bytes: 0,
        modes_ok: true,
    };
    let mut pending: Vec<(String, PathBuf)> = Vec::new();
    let mut stack = vec![(top.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        let entries = host.fs.read_dir(&dir).map_err(read)?;
        for entry in entries {
            let rel = if prefix.is_empty() {
                entry.name.clone()
            } else {
                format!("{prefix}/{}", entry.name)
            };
            let path = dir.join(&entry.name);
            if entry.is_dir {
                let mode = host.fs.file_mode(&path).map_err(read)?.unwrap_or(DIR_MODE);
                found.modes_ok &= mode == DIR_MODE;
                found.dirs.push((rel.clone(), mode));
                stack.push((path, rel));
                continue;
            }
            if prefix.is_empty() && entry.name == MARKER {
                continue;
            }
            pending.push((rel, path));
        }
    }
    // Every file is read and hashed in full, by up to eight threads; the
    // digest folds the sorted list, so the result equals a serial walk.
    let total = pending.len();
    let phase_start = host.clock.mono_ns();
    let done = AtomicUsize::new(0);
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 8);
    let chunk = pending.len().div_ceil(threads).max(1);
    let hashed: Vec<Result<Vec<(FileEntry, u64)>>> = std::thread::scope(|scope| {
        let handles: Vec<_> = pending
            .chunks(chunk)
            .map(|part| {
                let done = &done;
                scope.spawn(move || {
                    part.iter()
                        .map(|(rel, path)| {
                            let data = host.fs.read(path).map_err(read)?;
                            let mode = host.fs.file_mode(path).map_err(read)?.unwrap_or(FILE_MODE);
                            let entry = ((rel.clone(), mode, sha256_hex(&data)), data.len() as u64);
                            if let Some(cb) = on_progress {
                                let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                                if n.is_multiple_of(64) || n == total {
                                    cb(VendorProgress {
                                        phase: VendorPhase::Verifying,
                                        done: n,
                                        total,
                                        crate_label: None,
                                        elapsed_ms: elapsed_ms(host, phase_start),
                                        finished: false,
                                    });
                                }
                            }
                            Ok(entry)
                        })
                        .collect::<Result<Vec<_>>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| {
                handle.join().unwrap_or_else(|_| {
                    Err(Error::invariant(
                        "vendor.worker",
                        "a vendor hash worker panicked",
                    ))
                })
            })
            .collect()
    });
    for part in hashed {
        for (entry, len) in part? {
            found.modes_ok &= entry.1 == FILE_MODE || entry.1 == EXEC_FILE_MODE;
            found.bytes += len;
            found.files.push(entry);
        }
    }
    if total > 0
        && let Some(cb) = on_progress
    {
        cb(VendorProgress {
            phase: VendorPhase::Verifying,
            done: total,
            total,
            crate_label: None,
            elapsed_ms: elapsed_ms(host, phase_start),
            finished: true,
        });
    }
    Ok(found)
}

/// Recompute the directory digest from disk and require the marker to exist,
/// parse, name this vendor id, and carry that digest. `None` means absent or
/// bad; the caller never uses such a directory.
pub(crate) fn verify(
    host: &Host<'_>,
    home: &Home,
    vendor_id: &str,
) -> Result<Option<(String, u64)>> {
    Ok(verify_files(host, home, vendor_id, None)?.map(|(digest, bytes, _)| (digest, bytes)))
}

/// [`verify`] plus the hashed file list.
fn verify_files(
    host: &Host<'_>,
    home: &Home,
    vendor_id: &str,
    on_progress: Option<VendorProgressCb<'_>>,
) -> Result<Option<(String, u64, Vec<FileEntry>)>> {
    let top = dir(home, vendor_id);
    if host.fs.metadata(&top).is_err() {
        return Ok(None);
    }
    let Ok(marker) = host.fs.read(&top.join(MARKER)) else {
        return Ok(None);
    };
    let Ok(marker) = serde_json::from_slice::<Value>(&marker) else {
        return Ok(None);
    };
    let walked = match walk(host, &top, on_progress) {
        Ok(found) => found,
        Err(_) => return Ok(None),
    };
    let digest = files_digest(&walked.files, &walked.dirs);
    let bytes = walked.bytes;
    let good = walked.modes_ok
        && marker.get("v").and_then(Value::as_u64) == Some(MARKER_VERSION)
        && marker.get("vendor_id").and_then(Value::as_str) == Some(vendor_id)
        && marker.get("files_digest").and_then(Value::as_str) == Some(digest.as_str());
    Ok(good.then_some((digest, bytes, walked.files)))
}

/// Make sure a verified vendor dir exists and hold its lock shared.
pub(crate) fn ensure(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    vendor_id: &str,
    trees: &[LockedTree],
    purpose: Purpose,
    notes: &mut Vec<Note>,
) -> Result<VendorHold> {
    ensure_inner(
        host, home, cas, vendor_id, trees, purpose, notes, false, None,
    )
    .map(|(hold, _)| hold)
}

#[allow(clippy::too_many_arguments)]
fn ensure_inner(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    vendor_id: &str,
    trees: &[LockedTree],
    purpose: Purpose,
    notes: &mut Vec<Note>,
    defer_retain: bool,
    on_progress: Option<VendorProgressCb<'_>>,
) -> Result<(VendorHold, Option<RootConfirm>)> {
    let dev = purpose == Purpose::Dev;
    let root = root_id(vendor_id)?;
    let lock_path = crate::vendor_lock_path(home, vendor_id);
    let keys: Vec<String> = trees
        .iter()
        .map(|tree| tree.tree.as_str().to_string())
        .collect();
    let map_retain_err = |error: Error| {
        if error.code == "cas.root_missing" {
            Error::operational(
                "conformance.sources_missing",
                format!("{}; run xqua fetch", error.message),
            )
        } else {
            error
        }
    };
    let mut home = home.clone();
    let mut confirm = None;
    let empty = keys.is_empty();
    let mut just_materialized = false;
    for _round in 0..ROUNDS {
        // 1. Protect the trees under a root; rank 20 is taken and released
        // inside. An empty vendor set references no CAS object, so the root
        // lock and its directory fsync are skipped. The vendor dir is still
        // verified below, including the empty-dir read.
        if empty {
            if defer_retain {
                confirm = Some(RootConfirm::empty());
            }
        } else if defer_retain {
            confirm = Some(cas.retain_deferred(&root, &keys).map_err(map_retain_err)?);
        } else {
            cas.retain(&root, &keys).map_err(map_retain_err)?;
        }
        step(host, "after_retain")?;
        // 2. Shared, then the lock-free root check. Vendor GC removes a vendor
        // root only while holding this lock exclusive.
        let shared = lock_with(
            host.fs,
            &lock_path,
            LockMode::Shared,
            home.lock_deadline_ns(),
            host.clock,
        )?;
        if !empty && !cas.root_exists(&root)? {
            drop(shared);
            continue;
        }
        // 3. Verify. A good directory is used as is. A dev run first tries
        // the stat cache; a gate, or any stat mismatch, rehashes every file.
        let started = host.clock.mono_ns();
        let top = dir(&home, vendor_id);
        if dev && let Some((files_digest, bytes)) = vendor_stat::verify(&home, vendor_id, &top) {
            return Ok((
                VendorHold {
                    _lock: shared,
                    files_digest,
                    bytes,
                    verify_ms: host.clock.mono_ns().saturating_sub(started) / 1_000_000,
                    verify: if just_materialized {
                        Verify::Full
                    } else {
                        Verify::Stat
                    },
                },
                confirm,
            ));
        }
        let clock = if dev {
            vendor_stat::touch_clock(&home)
        } else {
            None
        };
        if let Some((files_digest, bytes, files)) =
            verify_files(host, &home, vendor_id, on_progress)?
        {
            if let Some(clock) = clock {
                vendor_stat::record(&home, vendor_id, &top, clock, &files, &files_digest);
            }
            return Ok((
                VendorHold {
                    _lock: shared,
                    files_digest,
                    bytes,
                    verify_ms: host.clock.mono_ns().saturating_sub(started) / 1_000_000,
                    verify: Verify::Full,
                },
                confirm,
            ));
        }
        // 4. Escalate: release, take exclusive fresh, and re-check everything.
        let mut shared = shared;
        shared
            .release()
            .map_err(|e| Error::from_io("lock.failure", e))?;
        drop(shared);
        step(host, "escalate")?;
        let exclusive = lock_with(
            host.fs,
            &lock_path,
            LockMode::Exclusive,
            home.lock_deadline_ns(),
            host.clock,
        )?;
        if !empty && !cas.root_exists(&root)? {
            drop(exclusive);
            continue;
        }
        if verify(host, &home, vendor_id)?.is_none() {
            // 5. Never used or repaired in place: a bad or markerless
            // directory goes to trash, then a fresh staging is published.
            let top = dir(&home, vendor_id);
            if host.fs.metadata(&top).is_ok() {
                trash::trash(host, &home, &top, &format!("vendor-{vendor_id}"))?;
                notes.push(Note {
                    kind: "vendor.repaired",
                    data: json!({"vendor_id": vendor_id}),
                });
            }
            let (files_digest, bytes, files) =
                materialize_with_progress(host, &home, cas, vendor_id, trees, on_progress)?;
            notes.push(Note {
                kind: "vendor.materialized",
                data: json!({
                    "vendor_id": vendor_id,
                    "files_digest": files_digest,
                    "bytes": bytes,
                    "packages": trees.len(),
                }),
            });
            if dev {
                vendor_stat::record_after_materialize(
                    &home,
                    vendor_id,
                    &top,
                    &files,
                    &files_digest,
                );
            }
            just_materialized = true;
        }
        // 6. "Downgrade": release and return to the full re-check.
        drop(exclusive);
        home = home.renew_lock_deadline(host.clock.mono_ns());
    }
    Err(Error::operational(
        "vendor.contended",
        format!("the vendor dir {vendor_id} did not settle in {ROUNDS} rounds"),
    ))
}

/// Materialize every tree into staging, fsync bottom-up, write the marker
/// last, and rename into place. Called only under the exclusive lock.
#[cfg(test)]
pub(crate) fn materialize(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    vendor_id: &str,
    trees: &[LockedTree],
) -> Result<(String, u64, Vec<FileEntry>)> {
    materialize_with_progress(host, home, cas, vendor_id, trees, None)
}

fn materialize_with_progress(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    vendor_id: &str,
    trees: &[LockedTree],
    on_progress: Option<VendorProgressCb<'_>>,
) -> Result<(String, u64, Vec<FileEntry>)> {
    let fs = host.fs;
    let io = |e: std::io::Error| Error::from_io("vendor.write", e);
    let stage = staging(home, vendor_id);
    // The exclusive holder is the only possible writer.
    if fs.metadata(&stage).is_ok() {
        host.barrier()?;
        trash::remove_tree(&stage);
    }
    fs.create_dir_all(&stage).map_err(io)?;
    fs.set_file_mode(&stage, 0o700).map_err(io)?;
    let mut files: Vec<FileEntry> = Vec::new();
    let mut dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut total = 0u64;
    let mut packages = Vec::new();
    let total_crates = trees.len();
    let phase_start = host.clock.mono_ns();
    if total_crates > 0
        && let Some(cb) = on_progress
    {
        cb(VendorProgress {
            phase: VendorPhase::Materializing,
            done: 0,
            total: total_crates,
            crate_label: None,
            elapsed_ms: 0,
            finished: false,
        });
    }
    for (idx, tree) in trees.iter().enumerate() {
        let package = format!("{}-{}", tree.name, tree.version);
        let package_dir = stage.join(&package);
        let manifest: Value = serde_json::from_slice(&cas.get_tree(&tree.tree)?)
            .map_err(|e| Error::invariant("cas.corrupt", format!("tree {}: {e}", tree.tree)))?;
        let entries = manifest
            .get("entries")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                Error::invariant("cas.corrupt", format!("tree {} has no entries", tree.tree))
            })?;
        let mut checks = BTreeMap::new();
        let mut seen_dirs: BTreeSet<String> = BTreeSet::new();
        fs.create_dir_all(&package_dir).map_err(io)?;
        dirs.insert(package_dir.clone());
        for entry in entries {
            let path = entry.get("path").and_then(Value::as_str).unwrap_or("");
            let kind = entry.get("kind").and_then(Value::as_str).unwrap_or("");
            if kind != "file" {
                return Err(Error::invariant(
                    "cas.corrupt",
                    format!("tree {} has an unusable entry {path:?}", tree.tree),
                ));
            }
            let components = xqua_cas::validate_crate_entry_path(path).map_err(|why| {
                Error::invariant(
                    "cas.corrupt",
                    format!("tree {} has an unusable entry {path:?}: {why}", tree.tree),
                )
            })?;
            if checks.contains_key(path) || seen_dirs.contains(path) {
                return Err(Error::invariant(
                    "cas.corrupt",
                    format!("tree {} has a conflicting entry {path:?}", tree.tree),
                ));
            }
            let mut prefix = String::new();
            for component in &components[..components.len().saturating_sub(1)] {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(component);
                if checks.contains_key(&prefix) {
                    return Err(Error::invariant(
                        "cas.corrupt",
                        format!("tree {} has a conflicting entry {path:?}", tree.tree),
                    ));
                }
                seen_dirs.insert(prefix.clone());
            }
            let blob = BlobKey::parse(
                entry
                    .get("blob")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            )?;
            let exec = entry.get("exec").and_then(Value::as_bool).unwrap_or(false);
            let bytes = cas.get_blob(&blob)?;
            let dest = package_dir.join(components.iter().collect::<PathBuf>());
            if let Some(parent) = dest.parent() {
                fs.create_dir_all(parent).map_err(io)?;
                let mut current = parent.to_path_buf();
                while current.starts_with(&package_dir) && dirs.insert(current.clone()) {
                    if !current.pop() {
                        break;
                    }
                }
            }
            #[cfg(unix)]
            let mode = if exec { EXEC_FILE_MODE } else { FILE_MODE };
            #[cfg(not(unix))]
            let mode = {
                let _ = exec;
                FILE_MODE
            };
            write_file(host, &dest, &bytes, mode)?;
            let sha = sha256_hex(&bytes);
            total += bytes.len() as u64;
            checks.insert(path.to_string(), sha.clone());
            files.push((format!("{package}/{path}"), mode, sha));
        }
        let checksum = serde_json::to_vec(&json!({"files": checks, "package": tree.checksum}))
            .map_err(|e| Error::invariant("vendor.encode", e.to_string()))?;
        write_file(
            host,
            &package_dir.join(".cargo-checksum.json"),
            &checksum,
            FILE_MODE,
        )?;
        total += checksum.len() as u64;
        files.push((
            format!("{package}/.cargo-checksum.json"),
            FILE_MODE,
            sha256_hex(&checksum),
        ));
        packages.push(json!({
            "name": tree.name,
            "version": tree.version,
            "checksum": tree.checksum,
            "tree": tree.tree.as_str(),
        }));
        if let Some(cb) = on_progress {
            cb(VendorProgress {
                phase: VendorPhase::Materializing,
                done: idx + 1,
                total: total_crates,
                crate_label: Some(&package),
                elapsed_ms: elapsed_ms(host, phase_start),
                finished: false,
            });
        }
    }
    // Directories normalized to DIR_MODE and durable, deepest first.
    let mut ordered: Vec<&PathBuf> = dirs.iter().collect();
    ordered.sort_by_key(|dir| std::cmp::Reverse(dir.components().count()));
    for dir in ordered {
        fs.set_file_mode(dir, DIR_MODE).map_err(io)?;
        fs.sync_dir(dir).map_err(io)?;
        step(host, "sync_dir")?;
    }
    let dir_modes: Vec<DirEntryMode> = dirs
        .iter()
        .filter_map(|dir| dir.strip_prefix(&stage).ok())
        .map(|rel| {
            let parts: Vec<String> = rel
                .components()
                .map(|part| part.as_os_str().to_string_lossy().into_owned())
                .collect();
            (parts.join("/"), DIR_MODE)
        })
        .collect();
    let files_digest = files_digest(&files, &dir_modes);
    let marker = canonical_json(&json!({
        "v": MARKER_VERSION,
        "vendor_id": vendor_id,
        "files_digest": files_digest,
        "bytes": total,
        "packages": packages,
    }))?;
    let marker_path = stage.join(MARKER);
    fs.write_new(&marker_path, &marker, FileMode::Private)
        .map_err(io)?;
    fs.set_file_mode(&marker_path, FILE_MODE).map_err(io)?;
    step(host, "marker")?;
    fs.sync_file(&marker_path).map_err(io)?;
    step(host, "marker_sync")?;
    // The top stays owner-writable so it can move between parents.
    fs.set_file_mode(&stage, DIR_MODE).map_err(io)?;
    fs.sync_dir(&stage).map_err(io)?;
    step(host, "staging_sync")?;
    let final_dir = dir(home, vendor_id);
    fs.rename(&stage, &final_dir).map_err(io)?;
    step(host, "rename")?;
    for parent in [stage.parent(), final_dir.parent()].into_iter().flatten() {
        fs.sync_dir(parent).map_err(io)?;
    }
    step(host, "parents_sync")?;
    if total_crates > 0
        && let Some(cb) = on_progress
    {
        cb(VendorProgress {
            phase: VendorPhase::Materializing,
            done: total_crates,
            total: total_crates,
            crate_label: None,
            elapsed_ms: elapsed_ms(host, phase_start),
            finished: true,
        });
    }
    Ok((files_digest, total, files))
}

fn write_file(host: &Host<'_>, path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let io = |e: std::io::Error| Error::from_io("vendor.write", e);
    host.fs
        .write_new(path, bytes, FileMode::Private)
        .map_err(io)?;
    host.fs.set_file_mode(path, mode).map_err(io)?;
    step(host, "write_file")?;
    host.fs.sync_file(path).map_err(io)?;
    step(host, "sync_file")
}

/// Record the last use of a vendor dir for budget eviction.
pub(crate) fn touch_used(host: &Host<'_>, home: &Home, vendor_id: &str, bytes: u64) -> Result<()> {
    let body = canonical_json(&json!({"last_used_ms": host.clock.wall_ms(), "bytes": bytes}))?;
    let path = home.path("build/vendor/used").join(vendor_id);
    // First creation is durable, so GC always discovers the dir. A later
    // update is a recency hint: a lost or torn one leaves the old
    // record or an unparsable file, and GC falls back to the vendor dir's
    // mtime plus the grace window; the pending vendor id is never a
    // candidate either way.
    if host.fs.metadata(&path).is_ok() {
        return xqua_os::replace_unsynced(host.fs, &home.cas_tmp(), &path, &body)
            .map_err(|e| Error::from_io("vendor.used", e));
    }
    atomic_write(host.fs, &home.cas_tmp(), &path, &body, FileMode::Private)
        .map_err(|e| Error::from_io("vendor.used", e))
}
