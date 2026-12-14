//! Unified lock-free sharded object store and LRU storage index.

#[cfg(windows)]
use std::time::Duration;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use xqua_cas::{
    BlobKey, TreeHash, canonical_json,
    hash::{DOMAIN_BLOB, DOMAIN_TREE, hash_bytes, hex_encode, is_hex64},
    validate_tree_manifest,
};
use xqua_os::{Error, FileMode, Fs, Host, Result, random_16_hex};

use crate::{
    ObjectKind, ObjectRef, SharedKind,
    frame::{
        MAX_SHARED_CANDIDATES, MAX_SHARED_ENVELOPE_BYTES, MAX_TREE_BYTES, SharedUnitEnvelope,
        decode_record_frame, encode_record_frame, validate_record_key, verify_shared_envelope,
    },
};

/// Age threshold in seconds before leftover `v1/tmp/*.part` files are swept at startup.
pub const STALE_PART_MAX_AGE_SECS: u64 = 3600;

/// Result of a store `put_*` operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutOutcome {
    /// True when the object did not previously exist on disk.
    pub created: bool,
    /// Stored byte length of the published object.
    pub bytes: u64,
    /// Previous stored byte length when an existing record or shared entry was replaced.
    pub previous_bytes: Option<u64>,
    /// Older shared entries `(key, size_bytes)` pruned to keep the newest 16 candidates.
    pub pruned_shared: Vec<(String, u64)>,
}

/// RAII guard that removes a staged `.part` file if dropped before disarming.
pub struct TempPathGuard {
    path: Option<PathBuf>,
}

impl TempPathGuard {
    /// Create a guard owning `path`.
    pub fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    /// Disarm removal after an atomic publish succeeded.
    pub fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let fs = Host::real().fs;
            let _ = fs.set_readonly(&path, false);
            let _ = fs.remove_file(&path);
        }
    }
}

/// Unified lock-free object store over `v1/{blobs,trees,records,shared,tmp}`.
#[derive(Clone, Debug)]
pub struct ObjectStore {
    root: PathBuf,
}

type ExistingVerifier<'a> = &'a dyn Fn(&[u8]) -> bool;

impl ObjectStore {
    /// Construct a store rooted at `root` without touching the filesystem yet.
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// Root directory of the store.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Verify that `root` and `v1` (if present) are not symlinks, and return root metadata.
    pub fn check_root_dir(&self) -> Result<xqua_os::Meta> {
        let fs = Host::real().fs;
        check_not_symlink(fs, &self.root)?;
        let v1 = self.root.join("v1");
        check_not_symlink(fs, &v1)?;
        fs.metadata(&self.root)
            .map_err(|e| Error::from_io("remote.transport", e))
    }

    /// Sweep `v1/tmp/*.part` files whose modification time exceeds `max_age_secs`.
    pub fn sweep_stale_parts(&self, max_age_secs: u64) -> Result<usize> {
        let host = Host::real();
        let fs = host.fs;
        check_not_symlink(fs, &self.root)?;
        let v1 = self.root.join("v1");
        check_not_symlink(fs, &v1)?;
        let tmp = v1.join("tmp");
        check_not_symlink(fs, &tmp)?;
        let entries = match fs.read_dir(&tmp) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(Error::from_io("remote.transport", e)),
        };
        let now_ms = host.clock.wall_ms();
        let max_age_ms = max_age_secs.saturating_mul(1000);
        let mut removed = 0usize;
        for entry in entries {
            if entry.is_dir || !entry.name.ends_with(".part") {
                continue;
            }
            let path = tmp.join(&entry.name);
            if fs.is_symlink(&path).unwrap_or(false) {
                continue;
            }
            if let Ok(meta) = fs.metadata(&path)
                && let Some(mod_ms) = meta.modified_ms
                && now_ms.saturating_sub(mod_ms) >= max_age_ms
            {
                let _ = fs.set_readonly(&path, false);
                if fs.remove_file(&path).is_ok() {
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }

    /// Check whether an object exists without reading its payload.
    pub fn exists(&self, kind: ObjectKind, key: &str) -> Result<bool> {
        let rel = object_rel_segments(kind, key)?;
        let path = self.checked_path(&rel)?;
        let fs = Host::real().fs;
        match fs.metadata(&path) {
            Ok(meta) => Ok(!meta.is_dir),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(Error::from_io("remote.transport", e)),
        }
    }

    /// Read and BLAKE3-verify a blob.
    pub fn get_blob(&self, key: &BlobKey) -> Result<Option<Vec<u8>>> {
        let rel = object_rel_segments(ObjectKind::Blob, key.as_str())?;
        let path = self.checked_path(&rel)?;
        let Some(bytes) = read_optional_file(Host::real().fs, &path)? else {
            return Ok(None);
        };
        let actual = hex_encode(&hash_bytes(DOMAIN_BLOB, &bytes));
        if actual != key.as_str() {
            return Err(Error::invariant(
                "remote.hash_mismatch",
                format!("blob {} failed BLAKE3 verification", key.as_str()),
            ));
        }
        Ok(Some(bytes))
    }

    /// Store a blob atomically after BLAKE3 verification and immutable check-before-write.
    pub fn put_blob(&self, key: &BlobKey, bytes: &[u8]) -> Result<PutOutcome> {
        let actual = hex_encode(&hash_bytes(DOMAIN_BLOB, bytes));
        if actual != key.as_str() {
            return Err(Error::invariant(
                "remote.hash_mismatch",
                format!("blob {} BLAKE3 digest mismatch", key.as_str()),
            ));
        }
        let rel = object_rel_segments(ObjectKind::Blob, key.as_str())?;
        let final_path = self.checked_path(&rel)?;
        let fs = Host::real().fs;
        if let Some(existing) = read_optional_file(fs, &final_path)? {
            let existing_hash = hex_encode(&hash_bytes(DOMAIN_BLOB, &existing));
            if existing_hash != key.as_str() {
                return Err(Error::invariant(
                    "remote.corrupt",
                    format!("existing stored blob {} is corrupt", key.as_str()),
                ));
            }
            return Ok(PutOutcome {
                created: false,
                bytes: existing.len() as u64,
                previous_bytes: Some(existing.len() as u64),
                pruned_shared: Vec::new(),
            });
        }
        let outcome = self.publish_immutable_bytes(&final_path, bytes, |disk| {
            hex_encode(&hash_bytes(DOMAIN_BLOB, disk)) == key.as_str()
        })?;
        Ok(outcome)
    }

    /// Stream an exact-length blob directly into `v1/tmp/*.part`, hash it, and publish atomically.
    pub fn put_blob_stream<R: Read>(
        &self,
        key: &BlobKey,
        len: u64,
        reader: &mut R,
    ) -> Result<PutOutcome> {
        let rel = object_rel_segments(ObjectKind::Blob, key.as_str())?;
        let final_path = self.checked_path(&rel)?;
        let fs = Host::real().fs;

        let mut temp_path = self.new_temp_part_path()?;
        let mut guard = TempPathGuard::new(temp_path.clone());
        fs.write_new(&temp_path, &[], FileMode::Private)
            .map_err(|e| Error::from_io("remote.transport", e))?;
        let mut writer = fs
            .create_writer(&temp_path, FileMode::Private)
            .map_err(|e| Error::from_io("remote.transport", e))?;

        let mut hasher = blake3::Hasher::new();
        hasher.update(DOMAIN_BLOB.as_bytes());
        hasher.update(&[0u8]);

        let mut remaining = len;
        let mut buf = [0u8; 64 * 1024];
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            let n = reader
                .read(&mut buf[..want])
                .map_err(|e| Error::from_io("remote.protocol", e))?;
            if n == 0 {
                return Err(Error::operational(
                    "remote.protocol",
                    "unexpected EOF while streaming blob body",
                ));
            }
            hasher.update(&buf[..n]);
            writer
                .write_all(&buf[..n])
                .map_err(|e| Error::from_io("remote.transport", e))?;
            remaining -= n as u64;
        }
        writer
            .flush()
            .map_err(|e| Error::from_io("remote.transport", e))?;
        drop(writer);

        let actual = hex_encode(hasher.finalize().as_bytes());
        if actual != key.as_str() {
            return Err(Error::invariant(
                "remote.hash_mismatch",
                format!("blob {} BLAKE3 digest mismatch", key.as_str()),
            ));
        }

        if let Some(existing) = read_optional_file(fs, &final_path)? {
            let existing_hash = hex_encode(&hash_bytes(DOMAIN_BLOB, &existing));
            if existing_hash != key.as_str() {
                return Err(Error::invariant(
                    "remote.corrupt",
                    format!("existing stored blob {} is corrupt", key.as_str()),
                ));
            }
            return Ok(PutOutcome {
                created: false,
                bytes: existing.len() as u64,
                previous_bytes: Some(existing.len() as u64),
                pruned_shared: Vec::new(),
            });
        }

        let created = self.finalize_temp_into(
            &mut temp_path,
            &mut guard,
            &final_path,
            true,
            Some(&|disk| hex_encode(&hash_bytes(DOMAIN_BLOB, disk)) == key.as_str()),
        )?;
        Ok(PutOutcome {
            created,
            bytes: len,
            previous_bytes: if created { None } else { Some(len) },
            pruned_shared: Vec::new(),
        })
    }

    /// Read and verify a tree manifest.
    pub fn get_tree(&self, key: &TreeHash) -> Result<Option<Vec<u8>>> {
        let rel = object_rel_segments(ObjectKind::Tree, key.as_str())?;
        let path = self.checked_path(&rel)?;
        let Some(bytes) = read_optional_file(Host::real().fs, &path)? else {
            return Ok(None);
        };
        if bytes.len() > MAX_TREE_BYTES {
            return Err(Error::operational(
                "remote.body_too_large",
                "stored tree exceeds 16 MiB cap",
            ));
        }
        let actual = hex_encode(&hash_bytes(DOMAIN_TREE, &bytes));
        if actual != key.as_str() {
            return Err(Error::invariant(
                "remote.hash_mismatch",
                format!("tree {} failed BLAKE3 verification", key.as_str()),
            ));
        }
        validate_tree_manifest(&bytes)
            .map_err(|e| Error::invariant("remote.corrupt", e.message))?;
        Ok(Some(bytes))
    }

    /// Store a tree manifest atomically after digest + manifest validation.
    pub fn put_tree(&self, key: &TreeHash, bytes: &[u8]) -> Result<PutOutcome> {
        if bytes.len() > MAX_TREE_BYTES {
            return Err(Error::operational(
                "remote.body_too_large",
                "tree manifest exceeds 16 MiB cap",
            ));
        }
        let actual = hex_encode(&hash_bytes(DOMAIN_TREE, bytes));
        if actual != key.as_str() {
            return Err(Error::invariant(
                "remote.hash_mismatch",
                format!("tree {} BLAKE3 digest mismatch", key.as_str()),
            ));
        }
        validate_tree_manifest(bytes).map_err(|e| Error::invariant("remote.corrupt", e.message))?;
        let rel = object_rel_segments(ObjectKind::Tree, key.as_str())?;
        let final_path = self.checked_path(&rel)?;
        let fs = Host::real().fs;
        if let Some(existing) = read_optional_file(fs, &final_path)? {
            let existing_hash = hex_encode(&hash_bytes(DOMAIN_TREE, &existing));
            if existing_hash != key.as_str() || validate_tree_manifest(&existing).is_err() {
                return Err(Error::invariant(
                    "remote.corrupt",
                    format!("existing stored tree {} is corrupt", key.as_str()),
                ));
            }
            return Ok(PutOutcome {
                created: false,
                bytes: existing.len() as u64,
                previous_bytes: Some(existing.len() as u64),
                pruned_shared: Vec::new(),
            });
        }
        self.publish_immutable_bytes(&final_path, bytes, |disk| {
            hex_encode(&hash_bytes(DOMAIN_TREE, disk)) == key.as_str()
                && validate_tree_manifest(disk).is_ok()
        })
    }

    /// Read and decode an `XQR1` record frame, returning the raw JSON payload.
    pub fn get_record(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let _ = validate_record_key(key)?;
        let rel = object_rel_segments(ObjectKind::Record, key)?;
        let path = self.checked_path(&rel)?;
        let Some(frame) = read_optional_file(Host::real().fs, &path)? else {
            return Ok(None);
        };
        let payload = decode_record_frame(key, &frame)?;
        Ok(Some(payload))
    }

    /// Encode and atomically publish an `XQR1` record frame.
    pub fn put_record(&self, key: &str, payload: &[u8]) -> Result<PutOutcome> {
        let frame = encode_record_frame(key, payload)?;
        let rel = object_rel_segments(ObjectKind::Record, key)?;
        let final_path = self.checked_path(&rel)?;
        let fs = Host::real().fs;
        let previous = match fs.metadata(&final_path) {
            Ok(meta) => {
                if let Some(existing) = read_optional_file(fs, &final_path)?
                    && existing == frame
                {
                    return Ok(PutOutcome {
                        created: false,
                        bytes: frame.len() as u64,
                        previous_bytes: Some(meta.len),
                        pruned_shared: Vec::new(),
                    });
                }
                Some(meta.len)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(Error::from_io("remote.transport", e)),
        };

        let mut temp_path = self.new_temp_part_path()?;
        let mut guard = TempPathGuard::new(temp_path.clone());
        fs.write_new(&temp_path, &frame, FileMode::Private)
            .map_err(|e| Error::from_io("remote.transport", e))?;
        let _ = self.finalize_temp_into(&mut temp_path, &mut guard, &final_path, false, None)?;
        Ok(PutOutcome {
            created: previous.is_none(),
            bytes: frame.len() as u64,
            previous_bytes: previous,
            pruned_shared: Vec::new(),
        })
    }

    /// List up to 16 newest shared unit keys for `(kind, pre)`, sorted by mtime desc.
    pub fn list_shared(&self, kind: SharedKind, pre: &str) -> Result<Vec<String>> {
        if !is_hex64(pre) {
            return Err(Error::usage(
                "remote.corrupt",
                "shared pre must be 64 lowercase hex",
            ));
        }
        let dir_rel = shared_dir_segments(kind, pre);
        let dir = self.checked_path(&dir_rel)?;
        let fs = Host::real().fs;
        let entries = match fs.read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(Error::from_io("remote.transport", e)),
        };
        let mut items: Vec<(u64, String)> = Vec::new();
        for entry in entries {
            if entry.is_dir {
                continue;
            }
            let Some(stem) = entry.name.strip_suffix(".json") else {
                continue;
            };
            if !is_hex64(stem) {
                continue;
            }
            let file_path = dir.join(&entry.name);
            if fs.is_symlink(&file_path)? {
                return Err(Error::invariant(
                    "remote.symlink_refused",
                    format!("symlink refused at {}", file_path.display()),
                ));
            }
            if let Ok(meta) = fs.metadata(&file_path) {
                items.push((meta.modified_ms.unwrap_or(0), stem.to_string()));
            }
        }
        items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        items.truncate(MAX_SHARED_CANDIDATES);
        Ok(items.into_iter().map(|(_, k)| k).collect())
    }

    /// Read and cryptographically verify a stored [`SharedUnitEnvelope`].
    pub fn get_shared(
        &self,
        kind: SharedKind,
        pre: &str,
        key: &str,
    ) -> Result<Option<SharedUnitEnvelope>> {
        let rel = shared_object_segments(kind, pre, key)?;
        let path = self.checked_path(&rel)?;
        let Some(bytes) = read_optional_file(Host::real().fs, &path)? else {
            return Ok(None);
        };
        if bytes.len() > MAX_SHARED_ENVELOPE_BYTES {
            return Err(Error::operational(
                "remote.body_too_large",
                "stored shared envelope exceeds 256 KiB cap",
            ));
        }
        let env: SharedUnitEnvelope = serde_json::from_slice(&bytes).map_err(|e| {
            Error::invariant(
                "remote.corrupt",
                format!("invalid shared envelope JSON: {e}"),
            )
        })?;
        verify_shared_envelope(&env, kind, pre, key)?;
        Ok(Some(env))
    }

    /// Atomically publish a [`SharedUnitEnvelope`] and prune entries beyond the newest 16.
    pub fn put_shared(&self, envelope: &SharedUnitEnvelope) -> Result<PutOutcome> {
        verify_shared_envelope(envelope, envelope.kind, &envelope.pre, &envelope.key)?;
        let bytes = canonical_json(envelope)?;
        if bytes.len() > MAX_SHARED_ENVELOPE_BYTES {
            return Err(Error::operational(
                "remote.body_too_large",
                "shared envelope exceeds 256 KiB cap",
            ));
        }
        let rel = shared_object_segments(envelope.kind, &envelope.pre, &envelope.key)?;
        let final_path = self.checked_path(&rel)?;
        let fs = Host::real().fs;
        let previous = match fs.metadata(&final_path) {
            Ok(meta) => Some(meta.len),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(Error::from_io("remote.transport", e)),
        };

        let mut temp_path = self.new_temp_part_path()?;
        let mut guard = TempPathGuard::new(temp_path.clone());
        fs.write_new(&temp_path, &bytes, FileMode::Private)
            .map_err(|e| Error::from_io("remote.transport", e))?;
        let _ = self.finalize_temp_into(&mut temp_path, &mut guard, &final_path, false, None)?;
        let pruned_shared = self.prune_shared_dir(envelope.kind, &envelope.pre)?;
        Ok(PutOutcome {
            created: previous.is_none(),
            bytes: bytes.len() as u64,
            previous_bytes: previous,
            pruned_shared,
        })
    }

    /// Remove an indexed object from disk (used by server/stdio LRU eviction).
    pub fn remove_indexed(&self, obj: &IndexedObject) -> io::Result<()> {
        let path = self
            .indexed_path(obj)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.message))?;
        let fs = Host::real().fs;
        match fs.set_readonly(&path, false) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        }
        match fs.remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Return the path for an indexed object.
    pub fn indexed_path(&self, obj: &IndexedObject) -> Result<PathBuf> {
        let rel = match obj.kind {
            IndexedKind::Blob => object_rel_segments(ObjectKind::Blob, &obj.key)?,
            IndexedKind::Tree => object_rel_segments(ObjectKind::Tree, &obj.key)?,
            IndexedKind::Record => object_rel_segments(ObjectKind::Record, &obj.key)?,
            IndexedKind::Shared => {
                let mut parts = obj.key.split('/');
                let kind_str = parts.next().unwrap_or("");
                let pre = parts.next().unwrap_or("");
                let key = parts.next().unwrap_or("");
                if parts.next().is_some() {
                    return Err(Error::invariant("remote.corrupt", "bad shared index key"));
                }
                let kind = match kind_str {
                    "compile" => SharedKind::Compile,
                    "run" => SharedKind::Run,
                    _ => return Err(Error::invariant("remote.corrupt", "bad shared kind")),
                };
                shared_object_segments(kind, pre, key)?
            }
        };
        let mut path = self.root.clone();
        for seg in rel {
            path.push(seg);
        }
        Ok(path)
    }

    fn prune_shared_dir(&self, kind: SharedKind, pre: &str) -> Result<Vec<(String, u64)>> {
        let dir_rel = shared_dir_segments(kind, pre);
        let dir = self.checked_path(&dir_rel)?;
        let fs = Host::real().fs;
        let entries = match fs.read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(Error::from_io("remote.transport", e)),
        };
        let mut items: Vec<(u64, String, u64, PathBuf)> = Vec::new();
        for entry in entries {
            if entry.is_dir {
                continue;
            }
            let Some(stem) = entry.name.strip_suffix(".json") else {
                continue;
            };
            if !is_hex64(stem) {
                continue;
            }
            let path = dir.join(&entry.name);
            if fs.is_symlink(&path).unwrap_or(false) {
                continue;
            }
            if let Ok(meta) = fs.metadata(&path) {
                items.push((
                    meta.modified_ms.unwrap_or(0),
                    stem.to_string(),
                    meta.len,
                    path,
                ));
            }
        }
        if items.len() <= MAX_SHARED_CANDIDATES {
            return Ok(Vec::new());
        }
        items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        let mut pruned = Vec::new();
        for (_, key, size, path) in items.into_iter().skip(MAX_SHARED_CANDIDATES) {
            let _ = fs.set_readonly(&path, false);
            if fs.remove_file(&path).is_ok() {
                pruned.push((key, size));
            }
        }
        Ok(pruned)
    }

    fn checked_path(&self, rel_segments: &[String]) -> Result<PathBuf> {
        let fs = Host::real().fs;
        check_not_symlink(fs, &self.root)?;
        let mut cur = self.root.clone();
        for seg in rel_segments {
            cur.push(seg);
            check_not_symlink(fs, &cur)?;
        }
        Ok(cur)
    }

    fn new_temp_part_path(&self) -> Result<PathBuf> {
        let fs = Host::real().fs;
        check_not_symlink(fs, &self.root)?;
        let v1 = self.root.join("v1");
        check_not_symlink(fs, &v1)?;
        let tmp = v1.join("tmp");
        check_not_symlink(fs, &tmp)?;
        fs.create_dir_all(&tmp)
            .map_err(|e| Error::from_io("remote.transport", e))?;
        check_not_symlink(fs, &v1)?;
        check_not_symlink(fs, &tmp)?;
        let rand = random_16_hex().map_err(|e| Error::from_io("remote.transport", e))?;
        Ok(tmp.join(format!("{}-{}.part", std::process::id(), &rand[..16])))
    }

    fn publish_immutable_bytes<F>(
        &self,
        final_path: &Path,
        bytes: &[u8],
        verify_existing: F,
    ) -> Result<PutOutcome>
    where
        F: Fn(&[u8]) -> bool,
    {
        let fs = Host::real().fs;
        let mut temp_path = self.new_temp_part_path()?;
        let mut guard = TempPathGuard::new(temp_path.clone());
        fs.write_new(&temp_path, bytes, FileMode::Private)
            .map_err(|e| Error::from_io("remote.transport", e))?;
        let created = self.finalize_temp_into(
            &mut temp_path,
            &mut guard,
            final_path,
            true,
            Some(&verify_existing),
        )?;
        Ok(PutOutcome {
            created,
            bytes: bytes.len() as u64,
            previous_bytes: if created {
                None
            } else {
                Some(bytes.len() as u64)
            },
            pruned_shared: Vec::new(),
        })
    }

    #[allow(clippy::ptr_arg)]
    fn finalize_temp_into(
        &self,
        temp_path: &mut PathBuf,
        guard: &mut TempPathGuard,
        final_path: &Path,
        immutable: bool,
        verify_existing: Option<ExistingVerifier<'_>>,
    ) -> Result<bool> {
        let fs = Host::real().fs;
        fs.sync_file(temp_path)
            .map_err(|e| Error::from_io("remote.transport", e))?;
        fs.set_readonly(temp_path, true)
            .map_err(|e| Error::from_io("remote.transport", e))?;

        let parent = final_path
            .parent()
            .ok_or_else(|| Error::invariant("remote.corrupt", "object path has no parent"))?;
        fs.create_dir_all(parent)
            .map_err(|e| Error::from_io("remote.transport", e))?;
        check_not_symlink(fs, parent)?;

        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut rename_res = fs.rename(temp_path, final_path);
        if let Err(ref err) = rename_res
            && is_concurrent_rename_error(err)
        {
            if immutable
                && let Some(verify) = verify_existing
                && let Some(existing) = read_optional_file(fs, final_path)?
            {
                if verify(&existing) {
                    return Ok(false);
                }
                return Err(Error::invariant(
                    "remote.corrupt",
                    "concurrently published object failed verification",
                ));
            }
            #[cfg(windows)]
            {
                const RENAME_BACKOFF_MS: [u64; 5] = [10, 25, 50, 100, 200];
                for ms in RENAME_BACKOFF_MS {
                    std::thread::sleep(Duration::from_millis(ms));
                    rename_res = fs.rename(temp_path, final_path);
                    match &rename_res {
                        Ok(()) => break,
                        Err(next_err) if is_concurrent_rename_error(next_err) => {
                            if immutable
                                && let Some(verify) = verify_existing
                                && let Some(existing) = read_optional_file(fs, final_path)?
                            {
                                if verify(&existing) {
                                    return Ok(false);
                                }
                                return Err(Error::invariant(
                                    "remote.corrupt",
                                    "concurrently published object failed verification",
                                ));
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        rename_res.map_err(|e| Error::from_io("remote.transport", e))?;
        guard.disarm();
        fs.sync_dir(parent)
            .map_err(|e| Error::from_io("remote.transport", e))?;
        Ok(true)
    }
}

/// Eviction tier order: referencers first (`Shared` -> `Record` -> `Tree` -> `Blob`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IndexedKind {
    Shared = 0,
    Record = 1,
    Tree = 2,
    Blob = 3,
}

/// Unique key for an object tracked in [`StorageIndex`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IndexedObject {
    pub kind: IndexedKind,
    pub key: String,
}

impl IndexedObject {
    /// Key for a blob, tree, or record.
    pub fn cas(kind: ObjectKind, key: impl Into<String>) -> Self {
        let kind = match kind {
            ObjectKind::Blob => IndexedKind::Blob,
            ObjectKind::Tree => IndexedKind::Tree,
            ObjectKind::Record => IndexedKind::Record,
        };
        Self {
            kind,
            key: key.into(),
        }
    }

    /// Key for a shared unit entry.
    pub fn shared(kind: SharedKind, pre: &str, key: &str) -> Self {
        Self {
            kind: IndexedKind::Shared,
            key: format!("{}/{pre}/{key}", kind.as_str()),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct EntryMeta {
    size: u64,
    last_used_seq: u64,
}

#[derive(Default)]
struct IndexState {
    entries: BTreeMap<IndexedObject, EntryMeta>,
    used_bytes: u64,
    seq: u64,
    inflight_reads: HashMap<IndexedObject, usize>,
    blobs: usize,
    trees: usize,
    records: usize,
    shared_entries: usize,
    evictions: u64,
}

impl IndexState {
    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    fn adjust_count(&mut self, kind: IndexedKind, delta: isize) {
        let target = match kind {
            IndexedKind::Blob => &mut self.blobs,
            IndexedKind::Tree => &mut self.trees,
            IndexedKind::Record => &mut self.records,
            IndexedKind::Shared => &mut self.shared_entries,
        };
        if delta >= 0 {
            *target = target.saturating_add(delta as usize);
        } else {
            *target = target.saturating_sub((-delta) as usize);
        }
    }

    fn insert_or_update(&mut self, obj: IndexedObject, size: u64) {
        let seq = self.next_seq();
        if let Some(prev) = self.entries.get_mut(&obj) {
            self.used_bytes = self.used_bytes.saturating_sub(prev.size);
            self.used_bytes = self.used_bytes.saturating_add(size);
            prev.size = size;
            prev.last_used_seq = seq;
        } else {
            self.adjust_count(obj.kind, 1);
            self.used_bytes = self.used_bytes.saturating_add(size);
            self.entries.insert(
                obj,
                EntryMeta {
                    size,
                    last_used_seq: seq,
                },
            );
        }
    }

    fn remove(&mut self, obj: &IndexedObject) -> Option<u64> {
        let removed = self.entries.remove(obj)?;
        self.used_bytes = self.used_bytes.saturating_sub(removed.size);
        self.adjust_count(obj.kind, -1);
        Some(removed.size)
    }
}

/// Snapshot of storage index counters for `/v1/stats` and `--ui`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IndexStats {
    pub blobs: usize,
    pub trees: usize,
    pub records: usize,
    pub shared_entries: usize,
    pub used_bytes: u64,
    pub evictions: u64,
}

/// RAII pin protecting an active `GET` read from concurrent LRU eviction.
pub struct InflightReadGuard {
    index: Arc<StorageIndex>,
    obj: IndexedObject,
}

impl Drop for InflightReadGuard {
    fn drop(&mut self) {
        let mut state = self.index.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(count) = state.inflight_reads.get_mut(&self.obj) {
            if *count <= 1 {
                state.inflight_reads.remove(&self.obj);
            } else {
                *count -= 1;
            }
        }
    }
}

struct EvictFlagGuard<'a>(&'a AtomicBool);

impl Drop for EvictFlagGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Thread-safe in-memory storage index with inflight read pins and single-flight LRU eviction.
pub struct StorageIndex {
    state: Mutex<IndexState>,
    evicting: AtomicBool,
}

impl StorageIndex {
    /// Sweep stale `.part` files (> 3600s) and scan `v1/` on disk into an initial index.
    pub fn scan_store(store: &ObjectStore) -> Result<Arc<Self>> {
        store.sweep_stale_parts(STALE_PART_MAX_AGE_SECS)?;
        let fs = Host::real().fs;
        let v1 = store.root().join("v1");
        let mut discovered: Vec<(u64, IndexedObject, u64)> = Vec::new();
        scan_cas_dir(fs, &v1.join("blobs"), IndexedKind::Blob, &mut discovered)?;
        scan_cas_dir(fs, &v1.join("trees"), IndexedKind::Tree, &mut discovered)?;
        scan_cas_dir(
            fs,
            &v1.join("records"),
            IndexedKind::Record,
            &mut discovered,
        )?;
        scan_shared_dir(fs, &v1.join("shared"), &mut discovered)?;

        discovered.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut state = IndexState::default();
        for (_, obj, size) in discovered {
            state.insert_or_update(obj, size);
        }
        Ok(Arc::new(Self {
            state: Mutex::new(state),
            evicting: AtomicBool::new(false),
        }))
    }

    /// Pin an object in `inflight_reads` and bump its LRU sequence.
    pub fn pin_read(self: &Arc<Self>, obj: IndexedObject) -> InflightReadGuard {
        {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let seq = state.next_seq();
            if let Some(meta) = state.entries.get_mut(&obj) {
                meta.last_used_seq = seq;
            }
            *state.inflight_reads.entry(obj.clone()).or_insert(0) += 1;
        }
        InflightReadGuard {
            index: Arc::clone(self),
            obj,
        }
    }

    /// Update LRU recency on a `HEAD` or metadata hit.
    pub fn touch(&self, obj: &IndexedObject) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let seq = state.next_seq();
        if let Some(meta) = state.entries.get_mut(obj) {
            meta.last_used_seq = seq;
        }
    }

    /// Record a completed `put_*` (and any pruned shared keys) in the index.
    pub fn record_put(
        &self,
        obj: IndexedObject,
        bytes: u64,
        shared_ctx: Option<(SharedKind, &str)>,
        pruned_shared: &[(String, u64)],
    ) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.insert_or_update(obj, bytes);
        if let Some((kind, pre)) = shared_ctx {
            for (pruned_key, _) in pruned_shared {
                let target = IndexedObject::shared(kind, pre, pruned_key);
                state.remove(&target);
            }
        }
    }

    /// Snapshot current index statistics.
    pub fn stats(&self) -> IndexStats {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        IndexStats {
            blobs: state.blobs,
            trees: state.trees,
            records: state.records,
            shared_entries: state.shared_entries,
            used_bytes: state.used_bytes,
            evictions: state.evictions,
        }
    }

    /// Enforce `max_bytes` using single-flight referencer-first LRU eviction.
    pub fn maybe_evict(&self, store: &ObjectStore, max_bytes: u64) -> u64 {
        let target = if max_bytes < 10_240 {
            max_bytes
        } else {
            (max_bytes * 9) / 10
        };
        let mut evicted_total = 0u64;
        loop {
            {
                let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
                if state.used_bytes <= max_bytes {
                    break;
                }
            }
            if self
                .evicting
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                break;
            }
            let made_progress = {
                let _reset = EvictFlagGuard(&self.evicting);
                self.run_eviction_pass(store, target, &mut evicted_total)
            };
            if !made_progress {
                break;
            }
        }
        evicted_total
    }

    fn run_eviction_pass(&self, store: &ObjectStore, target: u64, evicted_total: &mut u64) -> bool {
        let mut skipped: BTreeSet<IndexedObject> = BTreeSet::new();
        let mut made_progress = false;
        loop {
            let victim = {
                let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
                if state.used_bytes <= target || state.used_bytes == 0 {
                    break;
                }
                state
                    .entries
                    .iter()
                    .filter(|(obj, _)| {
                        state.inflight_reads.get(*obj).copied().unwrap_or(0) == 0
                            && !skipped.contains(*obj)
                    })
                    .min_by_key(|(obj, meta)| (obj.kind, meta.last_used_seq, &obj.key))
                    .map(|(obj, _)| obj.clone())
            };

            let Some(victim) = victim else {
                break;
            };

            if store.remove_indexed(&victim).is_ok() {
                let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
                if state.remove(&victim).is_some() {
                    state.evictions = state.evictions.saturating_add(1);
                    *evicted_total = evicted_total.saturating_add(1);
                    made_progress = true;
                }
            } else {
                skipped.insert(victim);
            }
        }
        made_progress
    }
}

fn scan_cas_dir(
    fs: &dyn Fs,
    base: &Path,
    kind: IndexedKind,
    out: &mut Vec<(u64, IndexedObject, u64)>,
) -> Result<()> {
    check_not_symlink(fs, base)?;
    let p1s = match fs.read_dir(base) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(Error::from_io("remote.transport", e)),
    };
    for p1 in p1s {
        if !p1.is_dir || p1.name.len() != 2 {
            continue;
        }
        let d1 = base.join(&p1.name);
        check_not_symlink(fs, &d1)?;
        let Ok(p2s) = fs.read_dir(&d1) else {
            continue;
        };
        for p2 in p2s {
            if !p2.is_dir || p2.name.len() != 2 {
                continue;
            }
            let d2 = d1.join(&p2.name);
            check_not_symlink(fs, &d2)?;
            let Ok(files) = fs.read_dir(&d2) else {
                continue;
            };
            for file in files {
                if file.is_dir || !is_hex64(&file.name) {
                    continue;
                }
                let path = d2.join(&file.name);
                if fs.is_symlink(&path).unwrap_or(false) {
                    continue;
                }
                if let Ok(meta) = fs.metadata(&path) {
                    out.push((
                        meta.modified_ms.unwrap_or(0),
                        IndexedObject {
                            kind,
                            key: file.name,
                        },
                        meta.len,
                    ));
                }
            }
        }
    }
    Ok(())
}

fn scan_shared_dir(
    fs: &dyn Fs,
    base: &Path,
    out: &mut Vec<(u64, IndexedObject, u64)>,
) -> Result<()> {
    check_not_symlink(fs, base)?;
    for kind in [SharedKind::Compile, SharedKind::Run] {
        let kind_dir = base.join(kind.as_str());
        check_not_symlink(fs, &kind_dir)?;
        let pre2s = match fs.read_dir(&kind_dir) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(Error::from_io("remote.transport", e)),
        };
        for pre2 in pre2s {
            if !pre2.is_dir || pre2.name.len() != 2 {
                continue;
            }
            let d1 = kind_dir.join(&pre2.name);
            check_not_symlink(fs, &d1)?;
            let Ok(pres) = fs.read_dir(&d1) else {
                continue;
            };
            for pre in pres {
                if !pre.is_dir || !is_hex64(&pre.name) {
                    continue;
                }
                let d2 = d1.join(&pre.name);
                check_not_symlink(fs, &d2)?;
                let Ok(files) = fs.read_dir(&d2) else {
                    continue;
                };
                for file in files {
                    if file.is_dir {
                        continue;
                    }
                    let Some(stem) = file.name.strip_suffix(".json") else {
                        continue;
                    };
                    if !is_hex64(stem) {
                        continue;
                    }
                    let path = d2.join(&file.name);
                    if fs.is_symlink(&path).unwrap_or(false) {
                        continue;
                    }
                    if let Ok(meta) = fs.metadata(&path) {
                        out.push((
                            meta.modified_ms.unwrap_or(0),
                            IndexedObject::shared(kind, &pre.name, stem),
                            meta.len,
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn check_not_symlink(fs: &dyn Fs, path: &Path) -> Result<()> {
    match fs.is_symlink(path) {
        Ok(true) => Err(Error::invariant(
            "remote.symlink_refused",
            format!("refusing symlink in remote store: {}", path.display()),
        )),
        Ok(false) => Ok(()),
        Err(e) => Err(Error::from_io("remote.transport", e)),
    }
}

fn read_optional_file(fs: &dyn Fs, path: &Path) -> Result<Option<Vec<u8>>> {
    match fs.read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::from_io("remote.transport", e)),
    }
}

pub(crate) fn object_rel_segments(kind: ObjectKind, key: &str) -> Result<Vec<String>> {
    if !is_hex64(key) {
        return Err(Error::invariant(
            "remote.corrupt",
            "object key must be 64 lowercase hex",
        ));
    }
    Ok(vec![
        "v1".to_string(),
        kind.plural().to_string(),
        key[0..2].to_string(),
        key[2..4].to_string(),
        key.to_string(),
    ])
}

fn shared_dir_segments(kind: SharedKind, pre: &str) -> Vec<String> {
    vec![
        "v1".to_string(),
        "shared".to_string(),
        kind.as_str().to_string(),
        pre[0..2].to_string(),
        pre.to_string(),
    ]
}

fn shared_object_segments(kind: SharedKind, pre: &str, key: &str) -> Result<Vec<String>> {
    if !is_hex64(pre) || !is_hex64(key) {
        return Err(Error::invariant(
            "remote.corrupt",
            "shared pre and key must be 64 lowercase hex",
        ));
    }
    let mut segs = shared_dir_segments(kind, pre);
    segs.push(format!("{key}.json"));
    Ok(segs)
}

fn is_concurrent_rename_error(err: &io::Error) -> bool {
    let base = matches!(
        err.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::AlreadyExists
    );
    #[cfg(windows)]
    {
        base || matches!(err.raw_os_error(), Some(5 | 32))
    }
    #[cfg(not(windows))]
    {
        base
    }
}

/// Filter `refs` to those absent from `store`.
pub fn find_missing_in_store(store: &ObjectStore, refs: &[ObjectRef]) -> Result<Vec<ObjectRef>> {
    let mut missing = Vec::new();
    for r in refs {
        if !store.exists(r.kind, &r.key)? {
            missing.push(r.clone());
        }
    }
    Ok(missing)
}
