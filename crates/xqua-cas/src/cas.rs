//! The content-addressed store: publish, lookup, roots, GC, verify.

use std::{
    collections::BTreeSet,
    io::{self, Cursor, Read, Write},
    path::{Path, PathBuf},
};

use serde::Serialize;
use serde_json::{Value, json};
use xqua_home::Home;
use xqua_os::{Error, FileMode, Host, LockMode, Result, atomic_write, lock_with, try_lock_with};

use crate::{
    hash::{
        DOMAIN_BLOB, DOMAIN_PACK_HEADER, DOMAIN_RECORD, DOMAIN_TREE, hash_bytes, hex_decode_32,
        hex_encode, is_hex64,
    },
    keys::{BlobKey, PackId, RootId, TreeHash},
};

const MAX_RECORD_BYTES: usize = 1024 * 1024;
// Indexes must be built before a lookup can see the record.
const PACK_SEAL_BYTES: u64 = 64 * 1024 * 1024;
const TRASH_RETENTION_MS: u64 = 60 * 60 * 1000;
const VERIFY_SAMPLE: usize = 64;
/// Every pack created by this release starts with one header
/// frame (the all-zero key, a 16-byte random nonce as payload) naming the
/// pack incarnation. `put_record` refuses the all-zero key, so no record
/// frame can pose as a header. The header's hash field covers
/// its whole frame (length, key, nonce) under its own domain, so a damaged
/// header never reads as a record frame, and so never as a legacy pack.
pub const PACK_HEADER_BYTES: usize = 68 + PACK_NONCE_BYTES;
const PACK_NONCE_BYTES: usize = 16;
const HEADER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const WRITE_PATCH_DOMAIN: &str = "xqua/writepatch/v1";

/// One GC run.
#[derive(Clone, Debug, Default, Serialize)]
pub struct GcReport {
    /// True when nothing was moved.
    pub dry_run: bool,
    /// Keys and packs eligible for the sweep.
    pub candidates: Vec<String>,
    /// Keys and packs actually moved to trash.
    pub removed: Vec<String>,
    /// Total candidate bytes.
    pub bytes: u64,
}

/// One verify run.
#[derive(Clone, Debug, Default, Serialize)]
pub struct VerifyReport {
    /// Files rehashed.
    pub checked: usize,
    /// Files that failed and were quarantined.
    pub corrupt: Vec<String>,
    /// First corrupt journal segment and byte offset, if any.
    pub journal_corrupt: Option<(u32, u64)>,
}

impl VerifyReport {
    /// True when nothing was corrupt.
    pub fn ok(&self) -> bool {
        self.corrupt.is_empty() && self.journal_corrupt.is_none()
    }
}

/// Witness that a deferred root confirm finished and the root directory entry
/// is durable. Private constructor so only [`RootConfirm::join`]
/// produces it.
#[derive(Debug)]
pub struct Confirmed(());

/// Background directory confirm for an identical root, overlapped with the
/// run. `None` when the root changed and was written
/// durably inline, or when thread spawning fell back inline.
#[must_use]
#[derive(Debug)]
pub struct RootConfirm(Option<std::thread::JoinHandle<io::Result<()>>>);

impl RootConfirm {
    /// No background confirm. Used when a run retains no CAS trees, so there
    /// is no `state/roots` directory fsync to overlap.
    pub fn empty() -> Self {
        RootConfirm(None)
    }

    /// Wait for the confirm thread, mapping any I/O error or panic to
    /// `cas.root_write`.
    pub fn join(mut self) -> Result<Confirmed> {
        if let Some(handle) = self.0.take() {
            match handle.join() {
                Ok(Ok(())) => {}
                Ok(Err(error)) => return Err(Error::from_io("cas.root_write", error)),
                Err(_) => {
                    return Err(Error::operational(
                        "cas.root_write",
                        "root confirm thread panicked",
                    ));
                }
            }
        }
        Ok(Confirmed(()))
    }
}

impl Drop for RootConfirm {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            let _ = handle.join();
        }
    }
}

/// Rank 20 held exclusive across several root removals. Dropping the guard
/// releases the lock.
pub struct RootsGuard<'c> {
    cas: &'c Cas<'c>,
    _handle: Box<dyn xqua_os::LockHandle>,
}

impl RootsGuard<'_> {
    /// Remove one root under the held lock. Never takes rank 20 again; a
    /// missing root is success.
    pub fn release(&self, root: &RootId) -> Result<()> {
        self.release_if_exists(root).map(|_| ())
    }

    /// Remove one root under the held lock; returns `Ok(false)` if absent.
    pub fn release_if_exists(&self, root: &RootId) -> Result<bool> {
        match self.cas.host.fs.remove_file(&self.cas.root_path(root)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(Error::from_io("cas.root_remove", e)),
        }
    }

    /// List all root ids in `state/roots/` starting with `prefix` under the
    /// held rank-20 lock, sorted ascending.
    pub fn list_with_prefix(&self, prefix: &str) -> Result<Vec<RootId>> {
        self.cas.list_roots_with_prefix(prefix)
    }

    /// The keys a retained root protects, read under the held lock.
    pub fn keys(&self, root: &RootId) -> Result<Vec<String>> {
        let bytes = self
            .cas
            .host
            .fs
            .read(&self.cas.root_path(root))
            .map_err(|e| Error::from_io("cas.root_read", e))?;
        serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|value| {
                value
                    .get("keys")?
                    .as_array()?
                    .iter()
                    .map(|key| key.as_str().map(str::to_string))
                    .collect()
            })
            .ok_or_else(|| {
                Error::operational("cas.root_read", format!("root {root} is not readable"))
            })
    }
}

/// One pending store notice: its path and its body, or why it is unreadable.
pub type Notice = (PathBuf, Result<Value>);

/// The store.
pub struct Cas<'a> {
    home: &'a Home,
    host: &'a Host<'a>,
}

impl<'a> Cas<'a> {
    /// Bind the store to a home and its seams.
    pub fn new(home: &'a Home, host: &'a Host<'a>) -> Self {
        Self { home, host }
    }

    // Paths. There is no second spelling.

    fn blobs_root(&self) -> PathBuf {
        self.home.path("cas/blobs")
    }

    fn trees_root(&self) -> PathBuf {
        self.home.path("cas/trees")
    }

    fn packs_root(&self) -> PathBuf {
        self.home.path("cas/packs")
    }

    fn object_path(&self, kind: &str, key: &str) -> PathBuf {
        let root = if kind == "blob" {
            self.blobs_root()
        } else {
            self.trees_root()
        };
        root.join(&key[0..2]).join(&key[2..4]).join(key)
    }

    fn lock_path(&self, key: &str) -> PathBuf {
        self.home.path("cas/locks").join(&key[0..2]).join(key)
    }

    fn pack_path(&self, id: &str) -> PathBuf {
        self.packs_root().join(format!("{id}.pack"))
    }

    fn sealed_path(&self, id: &str) -> PathBuf {
        self.packs_root().join(format!("{id}.sealed"))
    }

    fn pack_lock_path(&self, id: &str) -> PathBuf {
        self.packs_root().join(format!("{id}.lock"))
    }

    fn index_path(&self, key: &str) -> PathBuf {
        self.packs_root().join("index").join(&key[0..2]).join(key)
    }

    fn root_path(&self, root: &RootId) -> PathBuf {
        self.home.path("state/roots").join(root.as_str())
    }

    fn roots_dir(&self) -> PathBuf {
        self.home.path("state/roots")
    }

    fn trash_dir(&self) -> PathBuf {
        self.home.path("state/trash")
    }

    fn quarantine_dir(&self) -> PathBuf {
        self.home.path("state/quarantine")
    }

    /// The deadline for one blocking wait: `--lock-timeout` bounds each wait,
    /// so a long command (an engine run, a fetch) never fails on the sum of
    /// its own waits. Without a timeout the home's deadline is unchanged.
    fn wait_deadline(&self) -> Option<u64> {
        self.home
            .renew_lock_deadline(self.host.clock.mono_ns())
            .lock_deadline_ns()
    }

    // Failpoints.

    fn step(&self, kind: &str, step: &str) -> Result<()> {
        self.host
            .fp
            .check(&format!("cas.{kind}.{step}"))
            .map_err(Error::from_fault)
    }

    // Publish.

    /// Verify that an existing CAS object hashes cleanly to its expected digest,
    /// retrying transient Windows AV access/sharing errors before failing or
    /// quarantining on mismatch.
    fn verify_existing_object(
        &self,
        domain: &str,
        final_path: &Path,
        key: &str,
        hash: &[u8; 32],
    ) -> Result<()> {
        let fs = self.host.fs;
        #[cfg(windows)]
        let existing = {
            const READ_BACKOFF_MS: [u64; 4] = [10, 25, 50, 100];
            let mut attempt = 0usize;
            loop {
                match fs.read(final_path) {
                    Ok(bytes) => break bytes,
                    Err(e)
                        if is_windows_transient_access_error(&e)
                            && attempt < READ_BACKOFF_MS.len() =>
                    {
                        std::thread::sleep(std::time::Duration::from_millis(
                            READ_BACKOFF_MS[attempt],
                        ));
                        attempt += 1;
                    }
                    Err(e) => return Err(Error::from_io("cas.existing_read", e)),
                }
            }
        };
        #[cfg(not(windows))]
        let existing = fs
            .read(final_path)
            .map_err(|e| Error::from_io("cas.existing_read", e))?;
        if hash_bytes(domain, &existing) != *hash {
            self.quarantine(final_path, key)?;
            return Err(Error::invariant(
                "cas.corrupt",
                format!("existing object {key} did not rehash to its name"),
            ));
        }
        Ok(())
    }

    fn publish_stream(
        &self,
        domain: &str,
        kind: &str,
        reader: &mut dyn Read,
    ) -> Result<(String, u64)> {
        let fs = self.host.fs;
        self.step(kind, "1")?;
        fs.create_dir_all(&self.home.cas_tmp())
            .map_err(|e| Error::from_io("cas.tmp_dir", e))?;
        let random = xqua_os::random_16_hex().map_err(|e| Error::from_io("cas.tmp_name", e))?;
        let temp = self.home.cas_tmp().join(format!("{random}.part"));
        let mut hasher = blake3::Hasher::new();
        hasher.update(domain.as_bytes());
        hasher.update(&[0u8]);
        let mut writer = fs
            .create_writer(&temp, FileMode::Private)
            .map_err(|e| Error::from_io("cas.tmp_open", e))?;
        self.step(kind, "2")?;
        let mut buffer = vec![0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let read = reader
                .read(&mut buffer)
                .map_err(|e| Error::from_io("cas.read", e))?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
            writer
                .write_all(&buffer[..read])
                .map_err(|e| Error::from_io("cas.write", e))?;
            total += read as u64;
            self.step(kind, "3")?;
        }
        drop(writer);
        let hash = *hasher.finalize().as_bytes();
        let key = hex_encode(&hash);
        self.step(kind, "4")?;
        // Before the rename. The sync of the directory after it makes both durable.
        fs.sync_file_ordered(&temp)
            .map_err(|e| Error::from_io("cas.sync", e))?;
        // A crash here leaves a complete `.part` that was never made
        // read-only and never renamed: it must not be visible as a published
        // object, and the next publish rewrites it from scratch.
        self.step(kind, "4b")?;
        fs.set_readonly(&temp, true)
            .map_err(|e| Error::from_io("cas.mode", e))?;
        self.step(kind, "5")?;
        let final_path = self.object_path(kind, &key);
        let _lock = lock_with(
            fs,
            &self.lock_path(&key),
            LockMode::Exclusive,
            self.wait_deadline(),
            self.host.clock,
        )?;
        self.step(kind, "6")?;
        if fs.metadata(&final_path).is_ok() {
            let verified = self.verify_existing_object(domain, &final_path, &key, &hash);
            remove_readonly_file(fs, &temp);
            verified?;
            return Ok((key, total));
        }
        self.step(kind, "7")?;
        if let Some(parent) = final_path.parent() {
            fs.create_dir_all(parent)
                .map_err(|e| Error::from_io("cas.object_dir", e))?;
        }
        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut rename_res = fs.rename(&temp, &final_path);
        if let Err(ref err) = rename_res
            && is_concurrent_rename_error(err)
        {
            if fs.metadata(&final_path).is_ok() {
                let verified = self.verify_existing_object(domain, &final_path, &key, &hash);
                remove_readonly_file(fs, &temp);
                verified?;
                return Ok((key, total));
            }
            #[cfg(windows)]
            {
                const RENAME_BACKOFF_MS: [u64; 5] = [10, 25, 50, 100, 200];
                for ms in RENAME_BACKOFF_MS {
                    std::thread::sleep(std::time::Duration::from_millis(ms));
                    rename_res = fs.rename(&temp, &final_path);
                    match &rename_res {
                        Ok(()) => break,
                        Err(next_err) if is_concurrent_rename_error(next_err) => {
                            if fs.metadata(&final_path).is_ok() {
                                let verified =
                                    self.verify_existing_object(domain, &final_path, &key, &hash);
                                remove_readonly_file(fs, &temp);
                                verified?;
                                return Ok((key, total));
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        if let Err(err) = rename_res {
            remove_readonly_file(fs, &temp);
            return Err(Error::from_io("cas.rename", err));
        }
        self.step(kind, "8")?;
        if let Some(parent) = final_path.parent() {
            fs.sync_dir(parent)
                .map_err(|e| Error::from_io("cas.sync_dir", e))?;
        }
        Ok((key, total))
    }

    /// An object already present is rehashed under its shared lock and
    /// reused without writing (and fsyncing) a temp copy; a mismatch is
    /// quarantined exactly as in `publish_stream`. False when absent or
    /// unreadable (the caller publishes).
    fn existing(&self, domain: &str, kind: &str, key: &str) -> Result<bool> {
        let final_path = self.object_path(kind, key);
        let fs = self.host.fs;
        if fs.metadata(&final_path).is_err() {
            return Ok(false);
        }
        let _lock = lock_with(
            fs,
            &self.lock_path(key),
            LockMode::Shared,
            self.wait_deadline(),
            self.host.clock,
        )?;
        let Ok(existing) = fs.read(&final_path) else {
            return Ok(false);
        };
        if hex_encode(&hash_bytes(domain, &existing)) != key {
            self.quarantine(&final_path, key)?;
            return Err(Error::invariant(
                "cas.corrupt",
                format!("existing object {key} did not rehash to its name"),
            ));
        }
        Ok(true)
    }

    /// Store a blob from memory.
    pub fn put_blob(&self, bytes: &[u8]) -> Result<BlobKey> {
        let key = hex_encode(&hash_bytes(DOMAIN_BLOB, bytes));
        if self.existing(DOMAIN_BLOB, "blob", &key)? {
            return BlobKey::parse(key);
        }
        let mut reader = Cursor::new(bytes);
        let (key, _) = self.publish_stream(DOMAIN_BLOB, "blob", &mut reader)?;
        BlobKey::parse(key)
    }

    /// Store a blob from a stream.
    pub fn put_blob_stream(&self, reader: &mut dyn Read) -> Result<BlobKey> {
        let (key, _) = self.publish_stream(DOMAIN_BLOB, "blob", reader)?;
        BlobKey::parse(key)
    }

    /// Store a canonical tree manifest. An existing tree takes the same fast
    /// path as an existing blob: no temp write, no fsync.
    pub fn put_tree(&self, manifest: &[u8]) -> Result<TreeHash> {
        validate_tree_manifest(manifest)?;
        let key = hex_encode(&hash_bytes(DOMAIN_TREE, manifest));
        if self.existing(DOMAIN_TREE, "tree", &key)? {
            return TreeHash::parse(key);
        }
        let mut reader = Cursor::new(manifest);
        let (key, _) = self.publish_stream(DOMAIN_TREE, "tree", &mut reader)?;
        TreeHash::parse(key)
    }

    /// Read a blob, verifying its hash before serving it.
    pub fn get_blob(&self, key: &BlobKey) -> Result<Vec<u8>> {
        let path = self.object_path("blob", key.as_str());
        let bytes = match self.host.fs.read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(Error::operational(
                    "cas.missing",
                    format!("blob {} is not in the store", key),
                ));
            }
            Err(e) => return Err(Error::from_io("cas.read", e)),
        };
        if hex_encode(&hash_bytes(DOMAIN_BLOB, &bytes)) != key.as_str() {
            self.quarantine(&path, key.as_str())?;
            return Err(Error::invariant(
                "cas.corrupt",
                format!("blob {} failed its hash check and was quarantined", key),
            ));
        }
        Ok(bytes)
    }

    /// Expose a stored blob's path to `f` under its rank-50 shared lock after
    /// checking that the object exists (failing with `cas.missing` if absent).
    ///
    /// Holding `cas/locks/<2-hex>/<key>` shared prevents GC from moving the
    /// blob while `f` executes. Callers must treat the path as strictly
    /// read-only (never write, truncate, or chmod it).
    pub fn with_shared_blob_path<T>(
        &self,
        key: &BlobKey,
        f: impl FnOnce(&Path) -> Result<T>,
    ) -> Result<T> {
        let fs = self.host.fs;
        let path = self.object_path("blob", key.as_str());
        let check_exists = || match fs.metadata(&path) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(Error::operational(
                "cas.missing",
                format!("blob {key} is not in the store"),
            )),
            Err(e) => Err(Error::from_io("cas.meta", e)),
        };
        check_exists()?;
        let _lock = lock_with(
            fs,
            &self.lock_path(key.as_str()),
            LockMode::Shared,
            self.wait_deadline(),
            self.host.clock,
        )?;
        check_exists()?;
        f(&path)
    }

    /// Read a tree manifest.
    pub fn get_tree(&self, key: &TreeHash) -> Result<Vec<u8>> {
        let path = self.object_path("tree", key.as_str());
        let bytes = match self.host.fs.read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(Error::operational(
                    "cas.missing",
                    format!("tree {} is not in the store", key),
                ));
            }
            Err(e) => return Err(Error::from_io("cas.read_tree", e)),
        };
        if hex_encode(&hash_bytes(DOMAIN_TREE, &bytes)) != key.as_str() {
            self.quarantine(&path, key.as_str())?;
            return Err(Error::invariant(
                "cas.corrupt",
                format!("tree {} failed its hash check", key),
            ));
        }
        if let Err(err) = validate_tree_manifest(&bytes) {
            self.quarantine(&path, key.as_str())?;
            return Err(err);
        }
        Ok(bytes)
    }

    // Record packs.

    fn active_pack(&self) -> Result<PackId> {
        let fs = self.host.fs;
        for n in 0..10_000u32 {
            let id = format!("p{n}");
            if fs.metadata(&self.sealed_path(&id)).is_ok() {
                continue;
            }
            let size = fs
                .metadata(&self.pack_path(&id))
                .map(|m| m.len)
                .unwrap_or(0);
            if size >= PACK_SEAL_BYTES {
                continue;
            }
            return PackId::parse(id);
        }
        Err(Error::operational(
            "cas.pack_exhausted",
            "no writable record pack available",
        ))
    }

    fn encode_frame(key: &str, payload: &[u8]) -> Result<Vec<u8>> {
        let key_bytes = hex_decode_32(key)?;
        let record_hash = hash_bytes(DOMAIN_RECORD, payload);
        let mut frame = Vec::with_capacity(4 + 64 + payload.len());
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&key_bytes);
        frame.extend_from_slice(&record_hash);
        frame.extend_from_slice(payload);
        Ok(frame)
    }

    /// Cut a crash-partial trailing frame so the next append starts on a clean
    /// frame boundary. Returns the byte offset to append at. A genuinely
    /// corrupt frame (not a crash tail) is refused instead of silently
    /// discarding the valid records that follow it.
    fn repair_pack(&self, path: &Path, pack_id: &str) -> Result<u64> {
        let fs = self.host.fs;
        let bytes = match fs.read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(Error::from_io("cas.pack_read", e)),
        };
        match parse_pack(&bytes, self.durable_floor(pack_id, &bytes)) {
            PackParse::Complete(end) => Ok(end as u64),
            PackParse::Partial(end) => {
                if end < bytes.len() {
                    // The notice is durable before the cut, so a
                    // crash between them reports a cut that a rerun repeats.
                    self.write_notice(
                        &format!("pack-cut-{pack_id}-{end}"),
                        json!({
                            "kind": "cas.pack_cut",
                            "pack": pack_id,
                            "offset": end,
                            "dropped_bytes": bytes.len() - end,
                        }),
                    )?;
                    atomic_write(
                        fs,
                        &self.home.cas_tmp(),
                        path,
                        &bytes[..end],
                        FileMode::Private,
                    )
                    .map_err(|e| Error::from_io("cas.pack_repair", e))?;
                    let hint = self.pack_end_path(pack_id);
                    match last_frame_start(&bytes[..end]) {
                        Some(start) => atomic_write(
                            fs,
                            &self.home.cas_tmp(),
                            &hint,
                            format!("v2 {end} {start}\n").as_bytes(),
                            FileMode::Private,
                        )
                        .map_err(|e| Error::from_io("cas.pack_hint", e))?,
                        None => match fs.remove_file(&hint) {
                            Ok(()) => {}
                            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                            Err(e) => return Err(Error::from_io("cas.pack_hint", e)),
                        },
                    }
                }
                Ok(end as u64)
            }
            PackParse::Corrupt(at) => Err(Error::invariant(
                "cas.corrupt",
                format!("record pack {pack_id} is corrupt at byte {at}; refusing to append"),
            )),
        }
    }

    /// The largest frame end of `pack_id` proven durable, which
    /// no cut may go below. Proofs: an index entry on disk that names this
    /// pack incarnation (its nonce equals the pack header's; an
    /// index is written only after an fsync covering its frame), and a `v2`
    /// end hint whose last frame verifies. An entry naming another
    /// incarnation (a swept and reused id), a torn one, and every entry of a
    /// legacy pack without a header prove nothing. Zero when there is no
    /// proof. Runs only off the hot path (repair, a failed read, verify): it
    /// lists every index entry.
    fn durable_floor(&self, pack_id: &str, bytes: &[u8]) -> usize {
        let fs = self.host.fs;
        let mut floor = 0usize;
        if let Ok(hint) = fs.read(&self.pack_end_path(pack_id))
            && let Some((end, start)) = std::str::from_utf8(&hint)
                .ok()
                .and_then(|t| t.strip_prefix("v2 ")?.strip_suffix('\n')?.split_once(' '))
                .and_then(|(e, s)| Some((e.parse::<usize>().ok()?, s.parse::<usize>().ok()?)))
            && start < end
            && let Some(frame) = bytes.get(start..end)
            && matches!(parse_pack(frame, 0), PackParse::Complete(n) if n == frame.len())
        {
            floor = end;
        }
        let Some(nonce) = entry_nonce(bytes) else {
            return floor;
        };
        for (_, entry) in self.index_entries() {
            if entry.pack == pack_id && entry.nonce.as_deref() == Some(nonce.as_str()) {
                floor = floor.max(entry.offset.saturating_add(68).saturating_add(entry.len));
            }
        }
        floor
    }

    /// Every parsable record index entry with its path.
    fn index_entries(&self) -> Vec<(PathBuf, IndexEntry)> {
        let fs = self.host.fs;
        let index = self.packs_root().join("index");
        let mut out = Vec::new();
        for dir in fs.read_dir(&index).unwrap_or_default() {
            if !dir.is_dir {
                continue;
            }
            let dir = index.join(&dir.name);
            for entry in fs.read_dir(&dir).unwrap_or_default() {
                let path = dir.join(&entry.name);
                if let Ok(line) = fs.read(&path)
                    && let Some(parsed) = parse_index(&line)
                {
                    out.push((path, parsed));
                }
            }
        }
        out
    }

    /// Remove the index entries naming the incarnation
    /// `nonce` of `pack_id` (swept or quarantined), and its entries without
    /// a nonce. Entries of another incarnation are kept. Best effort: a
    /// stale entry left behind is ignored by every reader.
    fn drop_index_entries(&self, pack_id: &str, nonce: Option<&str>) {
        for (path, entry) in self.index_entries() {
            if entry.pack == pack_id && (entry.nonce.is_none() || entry.nonce.as_deref() == nonce) {
                let _ = self.host.fs.remove_file(&path);
            }
        }
    }

    /// What starts a pack that holds at least one frame, decided by format.
    /// Reads the header, and for a pack without one only its
    /// first frame.
    fn read_head(&self, pack_path: &Path) -> io::Result<Head> {
        let fs = self.host.fs;
        // A pack shorter than the range is a structural answer, not an I/O
        // failure.
        let range = |len: usize| match fs.read_range(pack_path, 0, len) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
            Err(e) => Err(e),
        };
        if let Some(head) = range(PACK_HEADER_BYTES)?
            && let Some(nonce) = pack_nonce(&head)
        {
            return Ok(Head::Valid(nonce));
        }
        let Some(len) = range(4)? else {
            return Ok(Head::Damaged);
        };
        let len = u32::from_be_bytes(len[..4].try_into().expect("four bytes")) as usize;
        if len <= MAX_RECORD_BYTES
            && let Some(first) = range(68 + len)?
            && frame_valid_at(&first, 0)
            && first[4..36].iter().any(|&b| b != 0)
        {
            return Ok(Head::Legacy);
        }
        Ok(Head::Damaged)
    }

    /// True when the frame at `offset` of `pack_id` lies in its crash tail.
    fn in_crash_tail(&self, pack_id: &str, bytes: &[u8], offset: usize) -> bool {
        matches!(parse_pack(bytes, self.durable_floor(pack_id, bytes)), PackParse::Partial(end) if offset >= end)
    }

    fn notices_dir(&self) -> PathBuf {
        self.home.path("cas/notices")
    }

    /// Record a store notice for the event log. The store cannot append
    /// events itself (the event log depends on the store), so a notice is an
    /// outbox entry: `xqua_record::EventLog::append` drains every pending
    /// notice into the log, in name order, before its own event.
    fn write_notice(&self, name: &str, body: Value) -> Result<()> {
        let fs = self.host.fs;
        fs.create_dir_all(&self.notices_dir())
            .map_err(|e| Error::from_io("cas.notice_dir", e))?;
        let mut bytes = crate::hash::canonical_json(&body)?;
        bytes.push(b'\n');
        atomic_write(
            fs,
            &self.home.cas_tmp(),
            &self.notices_dir().join(format!("{name}.json")),
            &bytes,
            FileMode::Private,
        )
        .map_err(|e| Error::from_io("cas.notice_write", e))
    }

    /// Pending store notices, in name order: `(path, body)`, where `body`
    /// carries `kind` and the event data, or the error for a notice file
    /// that cannot be read or parsed (the drain warns about it
    /// and leaves it in place).
    pub fn notices(&self) -> Result<Vec<Notice>> {
        let fs = self.host.fs;
        let mut entries = match fs.read_dir(&self.notices_dir()) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(Error::from_io("cas.notice_list", e)),
        };
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let mut out = Vec::new();
        for entry in entries {
            if entry.is_dir || !entry.name.ends_with(".json") {
                continue;
            }
            let path = self.notices_dir().join(&entry.name);
            let body = fs
                .read(&path)
                .map_err(|e| Error::from_io("cas.notice_read", e))
                .and_then(|bytes| {
                    serde_json::from_slice::<Value>(&bytes).map_err(|e| {
                        Error::invariant("cas.notice_parse", format!("unparsable notice: {e}"))
                    })
                });
            out.push((path, body));
        }
        Ok(out)
    }

    /// Remove a notice after its event is durable.
    pub fn clear_notice(&self, path: &Path) -> Result<()> {
        match self.host.fs.remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Error::from_io("cas.notice_remove", e)),
        }
    }

    fn pack_end_path(&self, id: &str) -> PathBuf {
        self.packs_root().join(format!("{id}.end"))
    }

    /// The append offset: the end hint when it names exactly the pack's
    /// current length and the last frame it names verifies, else a full
    /// parse that cuts a crash tail. The hint is `v2 <end> <start>\n` (the
    /// last frame spans `start..end`), rewritten after every append without
    /// fsync; a torn, empty, stale, or `v1` one never matches. The
    /// hint can be durable while the pack's tail is not (a zero-filled tail
    /// of the right length after a crash), so the frame ending at the hint
    /// must parse and hash-check before it is trusted.
    fn pack_end(&self, pack_path: &Path, pack_id: &str) -> Result<u64> {
        let fs = self.host.fs;
        let len = match fs.metadata(pack_path) {
            Ok(meta) => meta.len,
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => return Err(Error::from_io("cas.pack_meta", e)),
        };
        let hint = fs
            .read(&self.pack_end_path(pack_id))
            .ok()
            .and_then(|bytes| {
                let (end, start) = std::str::from_utf8(&bytes)
                    .ok()?
                    .strip_prefix("v2 ")?
                    .strip_suffix('\n')?
                    .split_once(' ')?;
                Some((end.parse::<u64>().ok()?, start.parse::<u64>().ok()?))
            });
        if let Some((end, start)) = hint
            && end == len
            && start < end
            && end - start <= (MAX_RECORD_BYTES + 68) as u64
            && fs
                .read_range(pack_path, start, (end - start) as usize)
                .is_ok_and(|frame| matches!(parse_pack(&frame, 0), PackParse::Complete(n) if n == frame.len()))
        {
            return Ok(len);
        }
        self.repair_pack(pack_path, pack_id)
    }

    /// Append a small record to a pack.
    ///
    /// Only the append runs under the pack lock (rank 60): the end hint makes
    /// the offset O(1), and the fsync, the index, and the seal marker follow
    /// after release, so writers never queue behind one another's fsyncs.
    /// Crash protocol: the index is written only after an fsync that covers
    /// the frame (a file fsync covers every earlier append, so a durable
    /// frame never follows a lost one), and a reader that finds an unindexed
    /// frame by scanning fsyncs the pack before returning it, so a visible
    /// record is always durable.
    pub fn put_record(&self, key: &str, payload: &[u8]) -> Result<()> {
        if !is_hex64(key) || key == HEADER_KEY {
            return Err(Error::usage(
                "cas.bad_record_key",
                "a record key is 64 lowercase hex characters, not all zero",
            ));
        }
        if payload.len() > MAX_RECORD_BYTES {
            return Err(Error::usage(
                "cas.record_too_large",
                format!("a record payload is at most {MAX_RECORD_BYTES} bytes"),
            ));
        }
        let fs = self.host.fs;
        let pack = self.active_pack()?;
        let frame = Self::encode_frame(key, payload)?;
        let lock = lock_with(
            fs,
            &self.pack_lock_path(pack.as_str()),
            LockMode::Exclusive,
            self.wait_deadline(),
            self.host.clock,
        )?;
        self.step("pack", "1")?;
        let pack_path = self.pack_path(pack.as_str());
        fs.create_dir_all(&self.packs_root())
            .map_err(|e| Error::from_io("cas.pack_dir", e))?;
        // A crash mid-append leaves a partial trailing frame, which never
        // matches the end hint: the parse finds the last complete, hash-valid
        // frame boundary and cuts the tail before writing, so one poisoned
        // append can never quarantine the whole pack.
        let start = self.pack_end(&pack_path, pack.as_str())?;
        // An empty pack (new, or cut to nothing) gets a header
        // with a fresh nonce in the same append as its first frame, so the
        // fsync below covers both and costs nothing extra. Otherwise the
        // header names the incarnation the index entry must carry; a legacy
        // pack without one keeps legacy entries.
        let (bytes, nonce) = if start == 0 {
            let nonce = xqua_os::random_16().map_err(|e| Error::from_io("cas.pack_nonce", e))?;
            let mut bytes = encode_header(&nonce);
            bytes.extend_from_slice(&frame);
            (bytes, Some(hex_encode(&nonce)))
        } else {
            match self
                .read_head(&pack_path)
                .map_err(|e| Error::from_io("cas.pack_read", e))?
            {
                Head::Valid(nonce) => (frame, Some(nonce)),
                Head::Legacy => (frame, None),
                // A pack with records and a damaged header is
                // corrupt, never demoted to legacy. Without its hint every
                // later append parses against the floor and refuses too.
                Head::Damaged => {
                    let _ = fs.remove_file(&self.pack_end_path(pack.as_str()));
                    return Err(Error::invariant(
                        "cas.corrupt",
                        format!(
                            "the header of record pack {} is damaged; refusing to append",
                            pack.as_str()
                        ),
                    ));
                }
            }
        };
        let offset = start + (bytes.len() - (68 + payload.len())) as u64;
        // Crash granularity: an append of at most 4096 bytes has a failpoint
        // at every byte, a larger one at every 4096-byte chunk boundary. A
        // fault at `at` leaves exactly the bytes before `at` appended;
        // otherwise the bytes go out in one append. Recovery works whatever
        // byte a crash stopped on, because repair cuts any partial trailing
        // frame (a torn header included).
        let chunk = if bytes.len() <= 4096 { 1 } else { 4096 };
        let mut faulted = None;
        for at in (0..bytes.len()).step_by(chunk) {
            if let Err(fault) = self.host.fp.check(&format!("cas.pack.byte.{at}")) {
                faulted = Some((at, fault));
                break;
            }
        }
        let written = faulted.as_ref().map_or(bytes.len(), |(at, _)| *at);
        if written > 0 {
            fs.append(&pack_path, &bytes[..written])
                .map_err(|e| Error::from_io("cas.pack_append", e))?;
        }
        if let Some((_, fault)) = faulted {
            return Err(Error::from_fault(fault));
        }
        let end = start + bytes.len() as u64;
        // Best effort: a lost hint costs the next append one parse.
        if let Ok(mut writer) =
            fs.create_writer(&self.pack_end_path(pack.as_str()), FileMode::Private)
        {
            let _ = writer.write_all(format!("v2 {end} {offset}\n").as_bytes());
        }
        drop(lock);
        self.step("pack", "2")?;
        match fs.sync_file(&pack_path) {
            Ok(()) => {}
            // GC swept the pack after the release: the record was
            // unreachable, so there is nothing left to index.
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(Error::from_io("cas.pack_sync", e)),
        }
        self.step("pack", "3")?;
        // The index is written without fsync, still strictly after
        // the pack fsync that covers its frame, so a visible index always
        // names a durable frame (and stays a durability proof for the pack's
        // durable floor). A lost or torn index reads as a miss: the scan finds the
        // frame and fsyncs the pack before serving it.
        let line = index_line(
            pack.as_str(),
            offset as usize,
            payload.len(),
            nonce.as_deref(),
        );
        xqua_os::replace_unsynced(
            fs,
            &self.home.cas_tmp(),
            &self.index_path(key),
            line.as_bytes(),
        )
        .map_err(|e| Error::from_io("cas.pack_index", e))?;
        self.step("pack", "4")?;
        if end >= PACK_SEAL_BYTES {
            let sealed = self.sealed_path(pack.as_str());
            atomic_write(
                fs,
                &self.home.cas_tmp(),
                &sealed,
                b"sealed\n",
                FileMode::Private,
            )
            .map_err(|e| Error::from_io("cas.pack_seal", e))?;
        }
        self.step("pack", "5")?;
        Ok(())
    }

    /// Read a record, repairing the index on a miss.
    pub fn get_record(&self, key: &str) -> Result<Vec<u8>> {
        if !is_hex64(key) {
            return Err(Error::usage(
                "cas.bad_record_key",
                "a record key is 64 lowercase hex characters",
            ));
        }
        let fs = self.host.fs;
        if key == HEADER_KEY {
            return Err(Error::operational(
                "cas.record_missing",
                "the all-zero key names a pack header, never a record",
            ));
        }
        if let Ok(line) = fs.read(&self.index_path(key))
            && let Some(IndexEntry {
                pack,
                offset,
                len,
                nonce,
            }) = parse_index(&line)
        {
            let pack_path = self.pack_path(&pack);
            let head_nonce = |fs: &dyn xqua_os::Fs| {
                fs.read_range(&pack_path, 0, PACK_HEADER_BYTES)
                    .ok()
                    .and_then(|head| pack_nonce(&head))
            };
            let current = head_nonce(fs);
            // Read only the indexed frame.
            let frame = if len > MAX_RECORD_BYTES {
                None
            } else {
                match fs.read_range(&pack_path, offset as u64, 68 + len) {
                    Ok(frame) => Some(frame),
                    // A pack shorter than the entry says, or gone: an answer
                    // about the pack, judged below.
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::UnexpectedEof | io::ErrorKind::NotFound
                        ) =>
                    {
                        None
                    }
                    // An I/O error says nothing about the bytes.
                    // One full read is tried; if it fails too the error is
                    // returned as an I/O error, never as `cas.corrupt`, and
                    // the pack keeps its hint.
                    Err(_) => match fs.read(&pack_path) {
                        Ok(bytes) => bytes
                            .get(offset..)
                            .and_then(|rest| rest.get(..68 + len))
                            .map(<[u8]>::to_vec),
                        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                        Err(e) => return Err(Error::from_io("cas.pack_read", e)),
                    },
                }
            };
            let read = frame.as_ref().and_then(|frame| {
                (frame[..4] == (len as u32).to_be_bytes())
                    .then(|| Self::frame_payload(frame, 0, len, key).ok())
                    .flatten()
            });
            match (&nonce, &current) {
                // The entry names this pack incarnation, so its
                // frame was fsynced before the entry was written: any failed
                // check (length header, key, hash, a short pack) is
                // corruption, unless the pack was swept or
                // replaced while we read it.
                (Some(nonce), Some(current)) if nonce == current => {
                    if let Some(payload) = read {
                        return Ok(payload);
                    }
                    if head_nonce(fs).as_ref() == Some(current) {
                        self.refuse_appends(&pack);
                        return Err(Error::invariant(
                            "cas.corrupt",
                            format!(
                                "record {key} failed its check at byte {offset} of pack {pack}, \
                                 below its durable floor"
                            ),
                        ));
                    }
                }
                // A legacy pack (no header) with a legacy entry: the frame
                // read, then the full read and the torn-tail path. Its entries never
                // raise the floor, so a crash tail reads as missing.
                (None, None) => {
                    if let Some(payload) = read {
                        return Ok(payload);
                    }
                    if let Ok(bytes) = fs.read(&pack_path)
                        && Self::frame_key_at(&bytes, offset) == Some(key.to_string())
                        && bytes
                            .get(offset..offset + 4)
                            .is_some_and(|header| header == (len as u32).to_be_bytes())
                    {
                        match Self::frame_payload(&bytes, offset, len, key) {
                            Err(_) if self.in_crash_tail(&pack, &bytes, offset) => {}
                            read => return read,
                        }
                    }
                }
                // An entry of another incarnation (its pack was swept and the
                // id reused), a torn one, or one missing its nonce: ignored.
                _ => {}
            }
        }
        // Miss: scan every pack, newest first, under its shared lock.
        for pack in self.list_packs()?.into_iter().rev() {
            let _lock = lock_with(
                fs,
                &self.pack_lock_path(&pack),
                LockMode::Shared,
                self.wait_deadline(),
                self.host.clock,
            )?;
            let bytes = fs
                .read(&self.pack_path(&pack))
                .map_err(|e| Error::from_io("cas.pack_read", e))?;
            if let Some((offset, len)) = Self::scan_pack(&bytes, key) {
                let payload = match Self::frame_payload(&bytes, offset, len, key) {
                    Err(_) if self.in_crash_tail(&pack, &bytes, offset) => continue,
                    read => read?,
                };
                // The frame may be one whose writer has not fsynced yet:
                // make it durable before anyone can act on it.
                fs.sync_file(&self.pack_path(&pack))
                    .map_err(|e| Error::from_io("cas.pack_sync", e))?;
                // An index entry is a floor proof for everything
                // before its frame, so only a frame in the contiguous
                // verified prefix is indexed. One found after a failing
                // frame is served and never indexed: the failing frame stays
                // a tail the next append cuts, never corruption below a
                // floor this read raised.
                if offset + 68 + len <= verified_prefix(&bytes) {
                    let line = index_line(&pack, offset, len, pack_nonce(&bytes).as_deref());
                    atomic_write(
                        fs,
                        &self.home.cas_tmp(),
                        &self.index_path(key),
                        line.as_bytes(),
                        FileMode::Private,
                    )
                    .map_err(|e| Error::from_io("cas.pack_index_repair", e))?;
                }
                return Ok(payload);
            }
        }
        Err(Error::operational(
            "cas.record_missing",
            format!("record {key} is not in any pack"),
        ))
    }

    /// A pack with a known-corrupt frame below its floor refuses
    /// appends. Removing the end hint under the pack lock sends the next
    /// append through the full parse against the durable floor, which
    /// refuses it (`cas.corrupt`) until `store verify` quarantines the pack.
    /// Best effort: verify finds the corruption whatever happens here.
    fn refuse_appends(&self, pack_id: &str) {
        let fs = self.host.fs;
        if let Ok(_lock) = lock_with(
            fs,
            &self.pack_lock_path(pack_id),
            LockMode::Exclusive,
            self.wait_deadline(),
            self.host.clock,
        ) {
            let _ = fs.remove_file(&self.pack_end_path(pack_id));
        }
    }

    fn scan_pack(bytes: &[u8], target: &str) -> Option<(usize, usize)> {
        // A frame with the all-zero key at offset 0 is the header slot,
        // whatever its length field says: a damaged header
        // must not misalign the walk over the records behind it.
        let header_slot = bytes.len() >= PACK_HEADER_BYTES && bytes[4..36].iter().all(|&b| b == 0);
        let mut offset = if header_slot { PACK_HEADER_BYTES } else { 0 };
        let mut found = None;
        while offset + 4 <= bytes.len() {
            let len = u32::from_be_bytes(bytes[offset..offset + 4].try_into().ok()?) as usize;
            let key_start = offset + 4;
            let key_end = key_start + 32;
            let hash_end = key_end + 32;
            let Some(payload_end) = hash_end.checked_add(len) else {
                break;
            };
            if len > MAX_RECORD_BYTES || payload_end > bytes.len() {
                break;
            }
            if hex_encode(&bytes[key_start..key_end]) == target
                && (frame_valid_at(bytes, offset) || found.is_none())
            {
                found = Some((offset, len));
            }
            offset = payload_end;
        }
        found
    }

    /// The key a frame at `offset` names, when its header is in bounds.
    fn frame_key_at(bytes: &[u8], offset: usize) -> Option<String> {
        let start = offset.checked_add(4)?;
        Some(hex_encode(bytes.get(start..start.checked_add(32)?)?))
    }

    fn frame_payload(bytes: &[u8], offset: usize, len: usize, key: &str) -> Result<Vec<u8>> {
        let overflow = || Error::invariant("cas.corrupt", "a record frame offset overflowed");
        let key_start = offset.checked_add(4).ok_or_else(overflow)?;
        let key_end = key_start.checked_add(32).ok_or_else(overflow)?;
        let hash_end = key_end.checked_add(32).ok_or_else(overflow)?;
        let end = hash_end.checked_add(len).ok_or_else(overflow)?;
        if end > bytes.len() {
            return Err(Error::invariant(
                "cas.corrupt",
                "a record frame ran past the pack end",
            ));
        }
        // The frame names its own key. A frame reached through a stale or
        // forged index offset must not be served as a different record.
        if hex_encode(&bytes[key_start..key_end]) != key {
            return Err(Error::invariant(
                "cas.corrupt",
                format!("record {key} was stored under a different frame key"),
            ));
        }
        let stored = &bytes[key_end..hash_end];
        let payload = &bytes[hash_end..end];
        if stored != hash_bytes(DOMAIN_RECORD, payload).as_slice() {
            return Err(Error::invariant(
                "cas.corrupt",
                format!("record {key} failed its hash check"),
            ));
        }
        Ok(payload.to_vec())
    }

    fn list_packs(&self) -> Result<Vec<String>> {
        let fs = self.host.fs;
        let entries = match fs.read_dir(&self.packs_root()) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(Error::from_io("cas.pack_list", e)),
        };
        let mut packs: Vec<String> = entries
            .into_iter()
            .filter(|e| !e.is_dir && e.name.ends_with(".pack"))
            .map(|e| e.name.trim_end_matches(".pack").to_string())
            .collect();
        packs.sort_by(|a, b| {
            let num_a = a.strip_prefix('p').and_then(|s| s.parse::<u32>().ok());
            let num_b = b.strip_prefix('p').and_then(|s| s.parse::<u32>().ok());
            match (num_a, num_b) {
                (Some(na), Some(nb)) => na.cmp(&nb),
                _ => a.cmp(b),
            }
        });
        Ok(packs)
    }

    // Roots.

    fn retain_checked(
        &self,
        root: &RootId,
        keys: &[String],
    ) -> Result<(Box<dyn xqua_os::LockHandle>, PathBuf, Vec<u8>)> {
        let fs = self.host.fs;
        let lock = lock_with(
            fs,
            &self.home.path("state/roots.lock"),
            LockMode::Exclusive,
            self.wait_deadline(),
            self.host.clock,
        )?;
        for key in keys {
            if !self.key_exists(key)? {
                return Err(Error::operational(
                    "cas.root_missing",
                    format!("{key} is not in the store"),
                ));
            }
        }
        let body = crate::canonical_json(&json!({"kind": "retained", "keys": keys}))?;
        Ok((lock, self.root_path(root), body))
    }

    /// Write a root that protects `keys`, verifying each key exists.
    pub fn retain(&self, root: &RootId, keys: &[String]) -> Result<()> {
        let fs = self.host.fs;
        let (_lock, path, body) = self.retain_checked(root, keys)?;
        // Identical bytes need no rewrite, but the writer that put them there
        // may have crashed between its rename and its directory fsync (the
        // file itself was ordered before the rename). Fsync the directory so
        // the entry is durable before reporting the root retained.
        if fs.read(&path).ok().as_deref() == Some(body.as_slice()) {
            if let Some(dir) = path.parent() {
                fs.sync_dir(dir)
                    .map_err(|e| Error::from_io("cas.root_write", e))?;
            }
            return Ok(());
        }
        atomic_write(fs, &self.home.cas_tmp(), &path, &body, FileMode::Private)
            .map_err(|e| Error::from_io("cas.root_write", e))
    }

    /// Atomically retain `keys` under `root` (rank 20 exclusive).
    ///
    /// Verifies that every tree object exists, matches its digest, passes
    /// `validate_tree_manifest`, and that every referenced `entries[*].blob`
    /// object file exists on disk while holding `state/roots.lock`, failing
    /// closed with `cas.root_missing` if any tree or blob is absent.
    pub fn retain_trees(&self, root: &RootId, keys: &[TreeHash]) -> Result<()> {
        let fs = self.host.fs;
        let _lock = lock_with(
            fs,
            &self.home.path("state/roots.lock"),
            LockMode::Exclusive,
            self.wait_deadline(),
            self.host.clock,
        )?;
        let sorted_keys: Vec<String> = keys
            .iter()
            .map(|k| k.as_str().to_string())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        for k in &sorted_keys {
            let tree_path = self.object_path("tree", k);
            let bytes = match fs.read(&tree_path) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Err(Error::operational(
                        "cas.root_missing",
                        format!("{k} is not in the store"),
                    ));
                }
                Err(e) => return Err(Error::from_io("cas.read_tree", e)),
            };
            if hex_encode(&hash_bytes(DOMAIN_TREE, &bytes)) != *k {
                self.quarantine(&tree_path, k)?;
                return Err(Error::invariant(
                    "cas.corrupt",
                    format!("tree {k} failed its hash check"),
                ));
            }
            if let Err(err) = validate_tree_manifest(&bytes) {
                self.quarantine(&tree_path, k)?;
                return Err(err);
            }
            let value: Value = serde_json::from_slice(&bytes).map_err(|e| {
                Error::invariant("cas.corrupt", format!("tree manifest is not JSON: {e}"))
            })?;
            let entries = value
                .get("entries")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    Error::invariant("cas.corrupt", "tree manifest has no entries array")
                })?;
            for entry in entries {
                if let Some(blob_val) = entry.get("blob") {
                    let Some(blob) = blob_val.as_str() else {
                        return Err(Error::invariant(
                            "cas.corrupt",
                            format!("tree {k} entry has non-string blob"),
                        ));
                    };
                    if !is_hex64(blob) {
                        return Err(Error::invariant(
                            "cas.corrupt",
                            format!("tree {k} entry has invalid blob key {blob:?}"),
                        ));
                    }
                    if fs.metadata(&self.object_path("blob", blob)).is_err() {
                        return Err(Error::operational(
                            "cas.root_missing",
                            format!("{blob} is not in the store"),
                        ));
                    }
                } else if entry.get("kind").and_then(Value::as_str) == Some("file") {
                    return Err(Error::invariant(
                        "cas.corrupt",
                        format!("tree {k} file entry is missing blob"),
                    ));
                }
            }
        }
        let path = self.root_path(root);
        let body = crate::canonical_json(&json!({"kind": "retained", "keys": sorted_keys}))?;
        if fs.read(&path).ok().as_deref() == Some(body.as_slice()) {
            if let Some(dir) = path.parent() {
                fs.sync_dir(dir)
                    .map_err(|e| Error::from_io("cas.root_write", e))?;
            }
            return Ok(());
        }
        atomic_write(fs, &self.home.cas_tmp(), &path, &body, FileMode::Private)
            .map_err(|e| Error::from_io("cas.root_write", e))
    }

    /// Atomically retain `WritePatch` manifest blobs and every child
    /// `payload.blob` key they reference under `root` (rank 20 exclusive).
    ///
    /// Manifests live in `cas/blobs` under `DOMAIN_BLOB` and carry
    /// `"domain": "xqua/writepatch/v1"` in their canonical JSON body. Both the
    /// manifest keys and all referenced child blob keys are written into the
    /// root file so `Cas::gc` keeps every referenced blob reachable without
    /// changing GC root expansion.
    pub fn retain_write_patch_keys(&self, root: &RootId, manifest_keys: &[BlobKey]) -> Result<()> {
        let fs = self.host.fs;
        let _lock = lock_with(
            fs,
            &self.home.path("state/roots.lock"),
            LockMode::Exclusive,
            self.wait_deadline(),
            self.host.clock,
        )?;
        let manifest_set: BTreeSet<String> = manifest_keys
            .iter()
            .map(|k| k.as_str().to_string())
            .collect();
        let mut child_blobs = BTreeSet::new();
        for k in &manifest_set {
            let manifest_path = self.object_path("blob", k);
            let bytes = match fs.read(&manifest_path) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Err(Error::operational(
                        "cas.root_missing",
                        format!("{k} is not in the store"),
                    ));
                }
                Err(e) => return Err(Error::from_io("cas.read", e)),
            };
            if hex_encode(&hash_bytes(DOMAIN_BLOB, &bytes)) != *k {
                self.quarantine(&manifest_path, k)?;
                return Err(Error::invariant(
                    "cas.corrupt",
                    format!("write patch manifest {k} failed its hash check"),
                ));
            }
            for blob in write_patch_payload_blobs(k, &bytes)? {
                child_blobs.insert(blob);
            }
        }
        for blob in &child_blobs {
            match fs.metadata(&self.object_path("blob", blob)) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Err(Error::operational(
                        "cas.root_missing",
                        format!("{blob} is not in the store"),
                    ));
                }
                Err(e) => return Err(Error::from_io("cas.meta", e)),
            }
        }
        let mut retained = manifest_set;
        retained.extend(child_blobs);
        let sorted_keys: Vec<String> = retained.into_iter().collect();
        let path = self.root_path(root);
        let body = crate::canonical_json(&json!({"kind": "retained", "keys": sorted_keys}))?;
        if fs.read(&path).ok().as_deref() == Some(body.as_slice()) {
            if let Some(dir) = path.parent() {
                fs.sync_dir(dir)
                    .map_err(|e| Error::from_io("cas.root_write", e))?;
            }
            return Ok(());
        }
        atomic_write(fs, &self.home.cas_tmp(), &path, &body, FileMode::Private)
            .map_err(|e| Error::from_io("cas.root_write", e))
    }

    /// List all existing root ids in `state/roots/` whose raw filename starts
    /// with `prefix`, sorted ascending. Lock-free directory read.
    pub fn list_roots_with_prefix(&self, prefix: &str) -> Result<Vec<RootId>> {
        let entries = match self.host.fs.read_dir(&self.roots_dir()) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(Error::from_io("cas.root_list", e)),
        };
        let mut out = Vec::new();
        for entry in entries {
            if entry.is_dir || !entry.name.starts_with(prefix) {
                continue;
            }
            out.push(RootId::parse(entry.name)?);
        }
        out.sort();
        Ok(out)
    }

    /// Like [`Cas::retain`], but when the root already holds identical bytes
    /// the directory confirm runs on a helper thread `xqua-root-confirm`
    /// (falling back inline if spawning fails).
    pub fn retain_deferred(&self, root: &RootId, keys: &[String]) -> Result<RootConfirm> {
        let fs = self.host.fs;
        let (_lock, path, body) = self.retain_checked(root, keys)?;
        let roots_dir = self.roots_dir();
        if fs.read(&path).ok().as_deref() == Some(body.as_slice()) {
            let confirm = fs
                .confirm_dir(&roots_dir)
                .map_err(|e| Error::from_io("cas.root_write", e))?;
            let spawned = if self.host.fp.check("cas.confirm.spawn_fail").is_ok() {
                std::thread::Builder::new()
                    .name("xqua-root-confirm".to_string())
                    .spawn(confirm)
                    .ok()
            } else {
                None
            };
            if let Some(handle) = spawned {
                return Ok(RootConfirm(Some(handle)));
            }
            let inline = fs
                .confirm_dir(&roots_dir)
                .map_err(|e| Error::from_io("cas.root_write", e))?;
            inline().map_err(|e| Error::from_io("cas.root_write", e))?;
            return Ok(RootConfirm(None));
        }
        atomic_write(fs, &self.home.cas_tmp(), &path, &body, FileMode::Private)
            .map_err(|e| Error::from_io("cas.root_write", e))?;
        Ok(RootConfirm(None))
    }

    /// Remove a root so GC may collect its keys.
    pub fn release(&self, root: &RootId) -> Result<()> {
        let fs = self.host.fs;
        let _lock = lock_with(
            fs,
            &self.home.path("state/roots.lock"),
            LockMode::Exclusive,
            self.wait_deadline(),
            self.host.clock,
        )?;
        let path = self.root_path(root);
        fs.remove_file(&path).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                Error::operational(
                    "cas.no_root",
                    format!("root {} does not exist", root.as_str()),
                )
            } else {
                Error::from_io("cas.root_remove", e)
            }
        })
    }

    /// True when the root file exists. A lock-free metadata read: callers
    /// that need the answer to stay true hold a lock the remover must take.
    pub fn root_exists(&self, root: &RootId) -> Result<bool> {
        match self.host.fs.metadata(&self.root_path(root)) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(Error::from_io("cas.root_read", e)),
        }
    }

    /// Take `state/roots.lock` (rank 20) exclusive once and return a guard
    /// that removes roots under that single hold.
    pub fn lock_roots(&self) -> Result<RootsGuard<'_>> {
        let handle = lock_with(
            self.host.fs,
            &self.home.path("state/roots.lock"),
            LockMode::Exclusive,
            self.wait_deadline(),
            self.host.clock,
        )?;
        Ok(RootsGuard {
            cas: self,
            _handle: handle,
        })
    }

    /// True when a key is a blob, a tree, or a record.
    pub fn key_exists(&self, key: &str) -> Result<bool> {
        if !is_hex64(key) {
            return Ok(false);
        }
        if self
            .host
            .fs
            .metadata(&self.object_path("blob", key))
            .is_ok()
        {
            return Ok(true);
        }
        if self
            .host
            .fs
            .metadata(&self.object_path("tree", key))
            .is_ok()
        {
            return Ok(true);
        }
        Ok(self.get_record(key).is_ok())
    }

    // GC.

    /// Expand newly discovered tree hashes into `state.marked`, once per tree.
    fn expand_trees<I>(&self, state: &mut GcMarkState, keys: I)
    where
        I: IntoIterator<Item = String>,
    {
        let fs = self.host.fs;
        let mut trees = Vec::new();
        for key in keys {
            if !state.expanded_trees.contains(&key)
                && fs.metadata(&self.object_path("tree", &key)).is_ok()
            {
                trees.push(key);
            }
        }
        while let Some(tree) = trees.pop() {
            if !state.expanded_trees.insert(tree.clone()) {
                continue;
            }
            if let Ok(bytes) = fs.read(&self.object_path("tree", &tree))
                && let Ok(value) = serde_json::from_slice::<Value>(&bytes)
                && let Some(entries) = value.get("entries").and_then(Value::as_array)
            {
                for entry in entries {
                    if let Some(blob) = entry.get("blob").and_then(Value::as_str) {
                        state.marked.insert(blob.to_string());
                    }
                }
            }
        }
    }

    /// Mark initially reachable keys from roots, trees, and evidence.
    ///
    /// `state/roots.lock` and `state/roots-publish.lock` are held Exclusive for
    /// the whole sweep, so roots and their trees are frozen once; evidence can
    /// append under rank 80 mid-sweep and is checked incrementally via
    /// `GcMarkState::refresh_evidence`.
    fn mark_initial(&self) -> Result<GcMarkState> {
        let fs = self.host.fs;
        let mut state = GcMarkState::default();
        if let Ok(entries) = fs.read_dir(&self.roots_dir()) {
            for entry in entries {
                if entry.is_dir {
                    continue;
                }
                let path = self.roots_dir().join(&entry.name);
                if let Ok(bytes) = fs.read(&path)
                    && let Ok(value) = serde_json::from_slice::<Value>(&bytes)
                    && let Some(keys) = value.get("keys").and_then(Value::as_array)
                {
                    for key in keys {
                        if let Some(text) = key.as_str() {
                            state.marked.insert(text.to_string());
                        }
                    }
                }
            }
        }
        let initial: Vec<String> = state.marked.iter().cloned().collect();
        self.expand_trees(&mut state, initial);
        state.refresh_evidence(self)?;
        Ok(state)
    }

    /// Sweep unreachable blobs, trees, and packs older than the grace period.
    pub fn gc(&self, dry_run: bool) -> Result<GcReport> {
        let fs = self.host.fs;
        let _roots = lock_with(
            fs,
            &self.home.path("state/roots.lock"),
            LockMode::Exclusive,
            self.wait_deadline(),
            self.host.clock,
        )?;
        let _roots_publish = lock_with(
            fs,
            &self.home.path("state/roots-publish.lock"),
            LockMode::Exclusive,
            self.wait_deadline(),
            self.host.clock,
        )?;
        let _gc = lock_with(
            fs,
            &self.home.path("cas/gc.lock"),
            LockMode::Exclusive,
            self.wait_deadline(),
            self.host.clock,
        )?;
        self.purge_trash()?;
        let config = self.home.config(self.host)?;
        let grace_ms = config.gc_grace_secs.saturating_mul(1000);
        let now = self.host.clock.wall_ms();
        let mut mark_state = self.mark_initial()?;
        let mut report = GcReport {
            dry_run,
            ..GcReport::default()
        };

        for kind in ["blob", "tree"] {
            for (key, path) in self.list_objects(kind, None)? {
                if mark_state.marked.contains(&key) {
                    continue;
                }
                let meta = fs
                    .metadata(&path)
                    .map_err(|e| Error::from_io("cas.gc_meta", e))?;
                if !old_enough(now, meta.modified_ms, grace_ms) {
                    continue;
                }
                report.candidates.push(format!("{kind}:{key}"));
                report.bytes += meta.len;
                if dry_run {
                    continue;
                }
                if let Some(_lock) = try_lock_with(fs, &self.lock_path(&key), LockMode::Exclusive)?
                {
                    // Roots are frozen for the whole sweep (exclusive ranks 20 and 29),
                    // but an evidence append takes only the rank-80 log lock
                    // and can land mid-sweep. Incrementally check newly added
                    // evidence after taking the candidate lock so any durable
                    // reference made before this decision is always seen.
                    mark_state.refresh_evidence(self)?;
                    if mark_state.marked.contains(&key) {
                        continue;
                    }
                    self.move_to_trash(&path, &key)?;
                    report.removed.push(format!("{kind}:{key}"));
                }
            }
        }

        for pack in self.list_packs()? {
            let pack_path = self.pack_path(&pack);
            let meta = fs
                .metadata(&pack_path)
                .map_err(|e| Error::from_io("cas.gc_pack_meta", e))?;
            if !old_enough(now, meta.modified_ms, grace_ms) {
                continue;
            }
            let bytes = match fs.read(&pack_path) {
                Ok(bytes) => bytes,
                Err(_) => continue,
            };
            if pack_has_marked(&bytes, &mark_state.marked) {
                continue;
            }
            report.candidates.push(format!("pack:{pack}"));
            report.bytes += meta.len;
            if dry_run {
                continue;
            }
            if let Some(_lock) =
                try_lock_with(fs, &self.pack_lock_path(&pack), LockMode::Exclusive)?
            {
                // The pack is append-only and mutable, so re-read it under the
                // exclusive lock; an append that finished after the first read
                // may have added a marked record. Incrementally refresh evidence
                // for the same reason as the object loop: an evidence append
                // that became durable during the sweep must protect its key.
                let fresh = match fs.read(&pack_path) {
                    Ok(bytes) => bytes,
                    Err(_) => continue,
                };
                mark_state.refresh_evidence(self)?;
                if pack_has_marked(&fresh, &mark_state.marked) {
                    continue;
                }
                self.move_to_trash(&pack_path, &format!("pack-{pack}"))?;
                let _ = fs.remove_file(&self.pack_end_path(&pack));
                self.drop_index_entries(&pack, entry_nonce(&fresh).as_deref());
                report.removed.push(format!("pack:{pack}"));
            }
        }
        Ok(report)
    }

    /// Every stored blob and its byte length.
    pub fn list_blobs(&self) -> Result<Vec<(String, u64)>> {
        Ok(self
            .list_objects("blob", None)?
            .into_iter()
            .map(|(key, path)| {
                let len = self
                    .host
                    .fs
                    .metadata(&path)
                    .map(|meta| meta.len)
                    .unwrap_or(0);
                (key, len)
            })
            .collect())
    }

    fn list_objects(&self, kind: &str, limit: Option<usize>) -> Result<Vec<(String, PathBuf)>> {
        let fs = self.host.fs;
        let root = if kind == "blob" {
            self.blobs_root()
        } else {
            self.trees_root()
        };
        let mut out = Vec::new();
        let first = match fs.read_dir(&root) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(Error::from_io("cas.list", e)),
        };
        for level1 in first {
            if !level1.is_dir {
                continue;
            }
            let path1 = root.join(&level1.name);
            let second = match fs.read_dir(&path1) {
                Ok(entries) => entries,
                Err(_) => continue,
            };
            for level2 in second {
                if !level2.is_dir {
                    continue;
                }
                let path2 = path1.join(&level2.name);
                let files = match fs.read_dir(&path2) {
                    Ok(entries) => entries,
                    Err(_) => continue,
                };
                for file in files {
                    if file.is_dir {
                        continue;
                    }
                    out.push((file.name.clone(), path2.join(&file.name)));
                    if limit.is_some_and(|cap| out.len() >= cap) {
                        return Ok(out);
                    }
                }
            }
        }
        Ok(out)
    }

    fn move_to_trash(&self, path: &Path, key: &str) -> Result<()> {
        let trash = self.trash_dir();
        xqua_os::trash(self.host.fs, path, &trash)
            .map(|_| ())
            .map_err(|e| {
                Error::new(
                    "cas.gc_trash",
                    e.exit,
                    format!("could not trash {key}: {}", e.message),
                )
            })
    }

    fn purge_trash(&self) -> Result<()> {
        let fs = self.host.fs;
        let now = self.host.clock.wall_ms();
        let entries = match fs.read_dir(&self.trash_dir()) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(Error::from_io("cas.trash_list", e)),
        };
        for entry in entries {
            if entry.is_dir {
                continue;
            }
            let path = self.trash_dir().join(&entry.name);
            let meta = match fs.metadata(&path) {
                Ok(meta) => meta,
                Err(_) => continue,
            };
            let Some(modified) = meta.modified_ms else {
                continue;
            };
            if now.saturating_sub(modified) >= TRASH_RETENTION_MS {
                remove_readonly_file(fs, &path);
            }
        }
        Ok(())
    }

    // Verify and quarantine.

    /// Rehash stored objects. `all` includes trees and packs; otherwise a
    /// sample of blobs is checked.
    pub fn verify(&self, all: bool) -> Result<VerifyReport> {
        let fs = self.host.fs;
        let mut report = VerifyReport::default();
        let blobs = self.list_objects("blob", (!all).then_some(VERIFY_SAMPLE))?;
        for (key, path) in blobs {
            report.checked += 1;
            let bytes = match fs.read(&path) {
                Ok(bytes) => bytes,
                Err(_) => continue,
            };
            if hex_encode(&hash_bytes(DOMAIN_BLOB, &bytes)) != key {
                self.quarantine(&path, &key)?;
                report.corrupt.push(format!("blob:{key}"));
            }
        }
        if all {
            for (key, path) in self.list_objects("tree", None)? {
                report.checked += 1;
                let bytes = match fs.read(&path) {
                    Ok(bytes) => bytes,
                    Err(_) => continue,
                };
                if hex_encode(&hash_bytes(DOMAIN_TREE, &bytes)) != key
                    || validate_tree_manifest(&bytes).is_err()
                {
                    self.quarantine(&path, &key)?;
                    report.corrupt.push(format!("tree:{key}"));
                }
            }
            for pack in self.list_packs()? {
                report.checked += 1;
                let bytes = match fs.read(&self.pack_path(&pack)) {
                    Ok(bytes) => bytes,
                    Err(_) => continue,
                };
                if matches!(
                    parse_pack(&bytes, self.durable_floor(&pack, &bytes)),
                    PackParse::Corrupt(_)
                ) {
                    self.quarantine(&self.pack_path(&pack), &format!("pack-{pack}"))?;
                    let _ = fs.remove_file(&self.pack_end_path(&pack));
                    self.drop_index_entries(&pack, entry_nonce(&bytes).as_deref());
                    report.corrupt.push(format!("pack:{pack}"));
                }
            }
        }
        report.journal_corrupt = crate::journal::Journal::new(self.home, self.host).verify()?;
        Ok(report)
    }

    fn quarantine(&self, path: &Path, key: &str) -> Result<PathBuf> {
        let fs = self.host.fs;
        fs.create_dir_all(&self.quarantine_dir())
            .map_err(|e| Error::from_io("cas.quarantine_dir", e))?;
        let dst = self
            .quarantine_dir()
            .join(format!("{key}.{}", self.host.clock.wall_ms()));
        if fs.rename(path, &dst).is_err() {
            let bytes = fs
                .read(path)
                .map_err(|e| Error::from_io("cas.quarantine_read", e))?;
            fs.write_new(&dst, &bytes, FileMode::Private)
                .map_err(|e| Error::from_io("cas.quarantine_write", e))?;
            remove_readonly_file(fs, path);
        }
        Ok(dst)
    }
}

fn remove_readonly_file(fs: &dyn xqua_os::Fs, path: &Path) {
    let _ = fs.set_readonly(path, false);
    let _ = fs.remove_file(path);
}

#[cfg(windows)]
fn is_windows_transient_access_error(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied || matches!(err.raw_os_error(), Some(5 | 32))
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

/// Validate a relative CAS tree entry path and return its `/` components.
///
/// Rejects empty paths, leading or trailing `/`, `\`, NUL or ASCII control
/// bytes (`0x00..=0x1f`, `0x7f`), empty segments (`//`), exact `.` and `..`
/// components, and component-0 Windows drive prefixes (`[A-Za-z]:*`). Allows
/// legitimate filenames with leading or interior dots such as `..y.js`,
/// `a..b`, and `.cargo_vcs_info.json`, and interior colons like `dir/a:b`.
pub fn validate_tree_entry_path(path: &str) -> std::result::Result<Vec<&str>, &'static str> {
    if path.is_empty() {
        return Err("an empty path");
    }
    if path.starts_with('/') {
        return Err("absolute or UNC path");
    }
    if path.ends_with('/') {
        return Err("trailing slash is not allowed");
    }
    if path.contains('\\') {
        return Err("a backslash is not allowed");
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("control character is not allowed");
    }
    let mut components = Vec::new();
    for (index, component) in path.split('/').enumerate() {
        if component.is_empty() || component == "." || component == ".." {
            return Err("empty, dot, or parent component");
        }
        if index == 0 {
            let bytes = component.as_bytes();
            if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
                return Err("a drive prefix is not allowed");
            }
        }
        components.push(component);
    }
    Ok(components)
}

/// Validate a portable crate archive or vendor entry path and return its `/`
/// components.
///
/// Enforces [`validate_tree_entry_path`] plus per-component trailing `.` or
/// `' '` rejection, case-insensitive Windows reserved device stem rejection
/// (`CON`, `PRN`, `AUX`, `NUL`, `COM1..COM9`, `LPT1..LPT9`), and top-level
/// `.cargo-checksum.json` rejection.
pub fn validate_crate_entry_path(path: &str) -> std::result::Result<Vec<&str>, &'static str> {
    let components = validate_tree_entry_path(path)?;
    if path == ".cargo-checksum.json" {
        return Err(".cargo-checksum.json is reserved");
    }
    for &component in &components {
        if component.ends_with('.') || component.ends_with(' ') {
            return Err("a component ends in a dot or space");
        }
        if is_reserved_device(component) {
            return Err("a reserved Windows device name");
        }
    }
    Ok(components)
}

fn is_reserved_device(component: &str) -> bool {
    let stem = component.split('.').next().unwrap_or(component);
    let upper = stem.to_ascii_uppercase();
    if matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return true;
    }
    let rest = upper
        .strip_prefix("COM")
        .or_else(|| upper.strip_prefix("LPT"));
    matches!(rest, Some(digit) if digit.len() == 1 && digit.as_bytes()[0].is_ascii_digit() && digit != "0")
}

/// Validate that a raw tree manifest is valid JSON whose entries all carry safe paths.
pub fn validate_tree_manifest(manifest: &[u8]) -> Result<()> {
    let value: Value = serde_json::from_slice(manifest)
        .map_err(|e| Error::invariant("cas.corrupt", format!("tree manifest is not JSON: {e}")))?;
    let entries = value
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::invariant("cas.corrupt", "tree manifest has no entries array"))?;
    for entry in entries {
        let path = entry
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::invariant("cas.corrupt", "tree manifest entry has no path"))?;
        validate_tree_entry_path(path).map_err(|why| {
            Error::invariant(
                "cas.corrupt",
                format!("tree manifest entry {path:?}: {why}"),
            )
        })?;
    }
    Ok(())
}

/// Extract and validate all `entries[*].payload.blob` keys from a canonical
/// `WritePatch` manifest stored under `DOMAIN_BLOB`.
fn write_patch_payload_blobs(manifest_key: &str, bytes: &[u8]) -> Result<Vec<String>> {
    let value: Value = serde_json::from_slice(bytes).map_err(|e| {
        Error::invariant(
            "cas.corrupt",
            format!("write patch manifest {manifest_key} is not JSON: {e}"),
        )
    })?;
    if value.get("domain").and_then(Value::as_str) != Some(WRITE_PATCH_DOMAIN) {
        return Err(Error::invariant(
            "cas.corrupt",
            format!("write patch manifest {manifest_key} has invalid domain"),
        ));
    }
    let entries = value
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            Error::invariant(
                "cas.corrupt",
                format!("write patch manifest {manifest_key} has no entries array"),
            )
        })?;
    let mut blobs = Vec::new();
    for entry in entries {
        let Some(entry_obj) = entry.as_object() else {
            return Err(Error::invariant(
                "cas.corrupt",
                format!("write patch manifest {manifest_key} entry is not an object"),
            ));
        };
        let Some(payload) = entry_obj.get("payload") else {
            continue;
        };
        if payload.is_null() {
            continue;
        }
        let Some(payload_obj) = payload.as_object() else {
            return Err(Error::invariant(
                "cas.corrupt",
                format!("write patch manifest {manifest_key} entry payload is not an object"),
            ));
        };
        if let Some(blob_val) = payload_obj.get("blob") {
            let Some(blob) = blob_val.as_str() else {
                return Err(Error::invariant(
                    "cas.corrupt",
                    format!("write patch manifest {manifest_key} entry has non-string blob"),
                ));
            };
            if !is_hex64(blob) {
                return Err(Error::invariant(
                    "cas.corrupt",
                    format!(
                        "write patch manifest {manifest_key} entry has invalid blob key {blob:?}"
                    ),
                ));
            }
            blobs.push(blob.to_string());
        } else if payload_obj.get("kind").and_then(Value::as_str) == Some("file") {
            return Err(Error::invariant(
                "cas.corrupt",
                format!("write patch manifest {manifest_key} file entry is missing blob"),
            ));
        }
    }
    Ok(blobs)
}

fn old_enough(now: u64, modified_ms: Option<u64>, grace_ms: u64) -> bool {
    let Some(modified) = modified_ms else {
        return true;
    };
    now.saturating_sub(modified) >= grace_ms
}

#[derive(Default)]
struct GcMarkState {
    marked: BTreeSet<String>,
    expanded_trees: BTreeSet<String>,
    seen_evidence: BTreeSet<String>,
    journal_cursor: Option<crate::journal::Cursor>,
}

impl GcMarkState {
    fn refresh_evidence(&mut self, cas: &Cas<'_>) -> Result<()> {
        let fs = cas.host.fs;
        let mut new_keys = BTreeSet::new();
        if let Ok(entries) = fs.read_dir(&cas.home.path("evidence/records")) {
            for entry in entries {
                if entry.is_dir || self.seen_evidence.contains(&entry.name) {
                    continue;
                }
                let path = cas.home.path("evidence/records").join(&entry.name);
                if let Ok(bytes) = fs.read(&path)
                    && let Ok(value) = serde_json::from_slice::<Value>(&bytes)
                {
                    collect_hex(&value, &mut new_keys);
                    self.seen_evidence.insert(entry.name);
                }
            }
        }
        let log = crate::journal::Journal::new(cas.home, cas.host)
            .peek(self.journal_cursor.clone(), &|k| {
                k == crate::journal::Kind::Evidence
            })?;
        self.journal_cursor = log.cursor;
        for frame in log.frames {
            if frame.kind == crate::journal::Kind::Evidence {
                collect_hex(&frame.body, &mut new_keys);
            }
        }
        let unseen: Vec<String> = new_keys
            .into_iter()
            .filter(|key| self.marked.insert(key.clone()))
            .collect();
        cas.expand_trees(self, unseen);
        Ok(())
    }
}

fn collect_hex(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::String(text) if is_hex64(text) => {
            out.insert(text.clone());
        }
        Value::Array(items) => {
            for item in items {
                collect_hex(item, out);
            }
        }
        Value::Object(map) => {
            for item in map.values() {
                collect_hex(item, out);
            }
        }
        _ => {}
    }
}

/// How a pack parses. `Complete` and `Partial` both describe a pack whose
/// complete frames are hash-valid; only `Partial` carries a crash tail.
enum PackParse {
    /// The whole file is complete, valid frames (end offset).
    Complete(usize),
    /// Valid complete frames up to the offset, then a crash tail: an
    /// unfinished frame, a zero fill, or a torn final frame.
    Partial(usize),
    /// A frame failed its check at the offset and a valid frame follows it
    /// (or more than one frame's worth of bytes does).
    Corrupt(usize),
}

/// Parse a pack against its durable floor. A frame that fails
/// any check (zero fill, short header, length overrun, hash) and starts
/// below `floor` is corruption: bytes an fsync covered never become a crash
/// tail, so nothing below the floor is ever cut. One that starts at or above
/// a nonzero floor is the crash tail (unsynced frames may all be torn, since
/// pages flush out of order). With no proof (floor 0) a failure is a crash
/// tail only when no valid frame starts after it.
fn parse_pack(bytes: &[u8], floor: usize) -> PackParse {
    let mut offset = 0usize;
    while offset < bytes.len() {
        // A zero-filled tail is never a frame (a record hash is never zero);
        // a short header, a length overrun, and a hash mismatch fail too.
        let failed = bytes[offset..].iter().all(|&b| b == 0)
            || bytes.len() - offset < 68
            || !frame_ok(bytes, offset);
        if failed {
            return if offset < floor {
                PackParse::Corrupt(offset)
            } else if floor > 0 || crash_tail(bytes, offset) {
                PackParse::Partial(offset)
            } else {
                PackParse::Corrupt(offset)
            };
        }
        let len =
            u32::from_be_bytes(bytes[offset..offset + 4].try_into().expect("four bytes")) as usize;
        offset += 68 + len;
    }
    if offset < floor {
        // Shorter than its proven durable extent: bytes were lost.
        return PackParse::Corrupt(offset);
    }
    PackParse::Complete(offset)
}

/// The end of the contiguous run of complete, valid frames from the start
/// of a pack: the offset of its first failing frame, or its length.
fn verified_prefix(bytes: &[u8]) -> usize {
    let mut offset = 0usize;
    while frame_ok(bytes, offset) {
        let len =
            u32::from_be_bytes(bytes[offset..offset + 4].try_into().expect("four bytes")) as usize;
        offset += 68 + len;
    }
    offset
}

/// True when a complete frame starts at `offset` and passes its length and
/// hash checks.
fn frame_valid_at(bytes: &[u8], offset: usize) -> bool {
    let Some(header) = bytes.get(offset..offset.saturating_add(68)) else {
        return false;
    };
    let len = u32::from_be_bytes(header[..4].try_into().expect("four bytes")) as usize;
    if len > MAX_RECORD_BYTES {
        return false;
    }
    bytes
        .get(offset + 68..offset + 68 + len)
        .is_some_and(|payload| header[36..] == hash_bytes(DOMAIN_RECORD, payload))
}

/// A frame at `offset` that fails its length or hash check is a
/// crash tail when it is the pack's final frame: what follows it fits in one
/// append (one frame of at most `MAX_RECORD_BYTES`, plus the header on a
/// pack's first append) and no valid frame starts
/// anywhere after it. A torn length header gives no trustworthy extent, so
/// "final" is judged by the absence of any later valid frame, never by the
/// damaged header. A failed frame followed by a valid one is corruption.
/// The scan is bounded by one frame and runs only on a failed check.
fn crash_tail(bytes: &[u8], offset: usize) -> bool {
    // A pack's first append carries its header too.
    bytes.len() - offset <= MAX_RECORD_BYTES + 68 + PACK_HEADER_BYTES
        && !(offset + 1..bytes.len()).any(|at| frame_valid_at(bytes, at))
}

/// A valid frame at `offset`: a record frame, or at offset 0 the header.
fn frame_ok(bytes: &[u8], offset: usize) -> bool {
    frame_valid_at(bytes, offset) || (offset == 0 && pack_nonce(bytes).is_some())
}

/// What starts a pack.
enum Head {
    /// A valid header frame carrying this incarnation nonce (32 hex).
    Valid(String),
    /// No header by format: the first frame is a valid record frame (a pack
    /// written before packs had headers).
    Legacy,
    /// Neither: a header or first frame that fails its check.
    Damaged,
}

/// The hash field of a header frame: over its length, key, and nonce.
fn header_hash(head: &[u8]) -> [u8; 32] {
    let mut covered = head[..36].to_vec();
    covered.extend_from_slice(&head[68..PACK_HEADER_BYTES]);
    hash_bytes(DOMAIN_PACK_HEADER, &covered)
}

fn encode_header(nonce: &[u8; PACK_NONCE_BYTES]) -> Vec<u8> {
    let mut head = Vec::with_capacity(PACK_HEADER_BYTES);
    head.extend_from_slice(&(PACK_NONCE_BYTES as u32).to_be_bytes());
    head.extend_from_slice(&[0u8; 64]);
    head.extend_from_slice(nonce);
    let hash = header_hash(&head);
    head[36..68].copy_from_slice(&hash);
    head
}

/// The incarnation nonce (32 hex) of a pack whose bytes
/// start with a valid header frame; `None` for a legacy pack (no header) or
/// a damaged one. A header from the first header format hashed only its
/// nonce, as a record frame does; it is still read (`ceiling: a pack created
/// with the first header format keeps a header whose hash does not cover its key, so a
/// flipped key bit there still reads as a legacy pack, revisit: when GC
/// rewrites packs`).
fn pack_nonce(bytes: &[u8]) -> Option<String> {
    let head = bytes.get(..PACK_HEADER_BYTES)?;
    (head[..4] == (PACK_NONCE_BYTES as u32).to_be_bytes()
        && head[4..36].iter().all(|&b| b == 0)
        && (head[36..68] == header_hash(head) || frame_valid_at(head, 0)))
    .then(|| hex_encode(&head[68..]))
}

/// The nonce index entries of this pack carry: the header's, read raw when
/// the header fails its check, so entries written for this
/// incarnation still prove its floor and a damaged header is corruption,
/// never a crash tail over durable records. `None` when a valid record
/// frame starts the pack (legacy) or it is shorter than a header.
fn entry_nonce(bytes: &[u8]) -> Option<String> {
    if let Some(nonce) = pack_nonce(bytes) {
        return Some(nonce);
    }
    if frame_valid_at(bytes, 0) {
        return None;
    }
    Some(hex_encode(bytes.get(68..PACK_HEADER_BYTES)?))
}

/// One record index line: `<pack> <offset> <len> <nonce>`, or the legacy
/// `<pack> <offset> <len>` (nonce `None`) for a pack without a header.
struct IndexEntry {
    pack: String,
    offset: usize,
    len: usize,
    nonce: Option<String>,
}

/// Parse an index line; a torn, padded, or malformed one is `None`.
fn parse_index(line: &[u8]) -> Option<IndexEntry> {
    let text = std::str::from_utf8(line).ok()?;
    let mut fields = text.split_whitespace();
    let pack = fields.next()?.to_string();
    let offset = fields.next()?.parse().ok()?;
    let len = fields.next()?.parse().ok()?;
    let nonce = match fields.next() {
        None => None,
        Some(n) if n.len() == 2 * PACK_NONCE_BYTES && is_lower_hex(n) => Some(n.to_string()),
        Some(_) => return None,
    };
    if fields.next().is_some() {
        return None;
    }
    Some(IndexEntry {
        pack,
        offset,
        len,
        nonce,
    })
}

fn is_lower_hex(text: &str) -> bool {
    text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn index_line(pack: &str, offset: usize, len: usize, nonce: Option<&str>) -> String {
    match nonce {
        Some(nonce) => format!("{pack} {offset} {len} {nonce}"),
        None => format!("{pack} {offset} {len}"),
    }
}

/// The start of the last frame in `bytes`, which must be complete, valid
/// frames (the prefix a parse accepted).
fn last_frame_start(bytes: &[u8]) -> Option<usize> {
    let mut offset = 0usize;
    let mut last = None;
    while offset + 68 <= bytes.len() {
        let len =
            u32::from_be_bytes(bytes[offset..offset + 4].try_into().expect("four bytes")) as usize;
        last = Some(offset);
        offset += 68 + len;
    }
    last
}

/// True when the pack contains a marked record. Also true whenever the parse
/// is not exactly complete: a partial crash tail or a corrupt frame must be
/// protected and repaired, never swept.
fn pack_has_marked(bytes: &[u8], marked: &BTreeSet<String>) -> bool {
    let mut offset = if pack_nonce(bytes).is_some() {
        PACK_HEADER_BYTES
    } else {
        0
    };
    while offset < bytes.len() {
        if bytes.len() - offset < 4 {
            return true;
        }
        let len =
            u32::from_be_bytes(bytes[offset..offset + 4].try_into().expect("four bytes")) as usize;
        if len > MAX_RECORD_BYTES {
            return true;
        }
        let Some(payload_end) = offset
            .checked_add(68)
            .and_then(|start| start.checked_add(len))
        else {
            return true;
        };
        if payload_end > bytes.len() {
            return true;
        }
        let key = hex_encode(&bytes[offset + 4..offset + 36]);
        if marked.contains(&key) {
            return true;
        }
        if &bytes[offset + 36..offset + 68]
            != hash_bytes(DOMAIN_RECORD, &bytes[offset + 68..payload_end]).as_slice()
        {
            return true;
        }
        offset = payload_end;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scan_pack_returns_last_valid_frame() {
        let key = "a".repeat(64);
        let mut pack = encode_header(&[1u8; PACK_NONCE_BYTES]);
        let old_frame = Cas::encode_frame(&key, b"old-record").expect("encode old");
        let new_offset = pack.len() + old_frame.len();
        let new_frame = Cas::encode_frame(&key, b"new-record").expect("encode new");
        pack.extend_from_slice(&old_frame);
        pack.extend_from_slice(&new_frame);
        assert_eq!(
            Cas::scan_pack(&pack, &key),
            Some((new_offset, b"new-record".len()))
        );
        // Trailing partial frame does not hide the last valid frame.
        pack.extend_from_slice(&old_frame[..10]);
        assert_eq!(
            Cas::scan_pack(&pack, &key),
            Some((new_offset, b"new-record".len()))
        );
    }

    fn sim_home(
        grace_secs: u64,
    ) -> (
        xqua_os_sim::SimFs,
        xqua_os_sim::SimClock,
        xqua_os_sim::SimFaults,
        Home,
    ) {
        use xqua_os::Fs;
        let fs = xqua_os_sim::SimFs::new();
        let clock = xqua_os_sim::SimClock::new();
        let faults = xqua_os_sim::SimFaults::new();
        let home = {
            let host = Host {
                fs: &fs,
                clock: &clock,
                fp: &faults,
            };
            let env = xqua_home::MapEnv::new().with_var("XQUA_HOME", xqua_os_sim::SIM_HOME);
            let home = Home::resolve(&env, &host).expect("resolve");
            home.ensure(&host).expect("ensure");
            home
        };
        let mut writer = fs
            .create_writer(&home.path("config.toml"), FileMode::Private)
            .expect("config");
        write!(
            writer,
            "[gc]\nbudget_bytes = 10737418240\ngrace_secs = {grace_secs}\n"
        )
        .expect("write config");
        (fs, clock, faults, home)
    }

    #[test]
    fn test_with_shared_blob_path_existing_and_missing() {
        use xqua_os::Fs;
        let (fs, clock, faults, home) = sim_home(0);
        let host = Host {
            fs: &fs,
            clock: &clock,
            fp: &faults,
        };
        let cas = Cas::new(&home, &host);
        let missing = BlobKey::parse("f".repeat(64)).expect("missing key");
        let err = cas
            .with_shared_blob_path(&missing, |_| Ok(()))
            .expect_err("missing blob must fail");
        assert_eq!(err.code, "cas.missing");

        let key = cas.put_blob(b"shared-payload").expect("put blob");
        let expected = cas.object_path("blob", key.as_str());
        let bytes = cas
            .with_shared_blob_path(&key, |path| {
                assert_eq!(path, expected.as_path());
                assert_eq!(xqua_os::held_ranks(), vec![50]);
                fs.read(path).map_err(|e| Error::from_io("cas.read", e))
            })
            .expect("shared blob path");
        assert_eq!(bytes, b"shared-payload");
        assert!(xqua_os::held_ranks().is_empty());
    }

    #[test]
    fn test_retain_write_patch_keys_preserves_manifest_and_children_across_gc() {
        let (fs, clock, faults, home) = sim_home(0);
        let host = Host {
            fs: &fs,
            clock: &clock,
            fp: &faults,
        };
        let cas = Cas::new(&home, &host);
        let blob_a = cas.put_blob(b"alpha").expect("put alpha");
        let blob_b = cas.put_blob(b"beta").expect("put beta");
        let orphan = cas.put_blob(b"orphan").expect("put orphan");
        let manifest = crate::canonical_json(&json!({
            "domain": WRITE_PATCH_DOMAIN,
            "v": 1,
            "entries": [
                {
                    "op": "created",
                    "path": "a.txt",
                    "payload": { "kind": "file", "blob": blob_a.as_str(), "mode": 420 }
                },
                {
                    "op": "modified",
                    "path": "b.txt",
                    "payload": { "kind": "file", "blob": blob_b.as_str(), "mode": 420 }
                },
                {
                    "op": "created",
                    "path": "link",
                    "payload": { "kind": "symlink", "target": "a.txt" }
                },
                {
                    "op": "removed",
                    "path": "old.txt",
                    "payload": null
                }
            ]
        }))
        .expect("canonical manifest");
        let manifest_key = cas.put_blob(&manifest).expect("put manifest");
        let root = RootId::parse("wp-test").expect("root id");
        cas.retain_write_patch_keys(&root, std::slice::from_ref(&manifest_key))
            .expect("retain write patch");
        // Idempotent repeat with duplicate input.
        cas.retain_write_patch_keys(&root, &[manifest_key.clone(), manifest_key.clone()])
            .expect("retain write patch idempotent");

        cas.gc(false).expect("gc while retained");
        assert_eq!(cas.get_blob(&manifest_key).expect("manifest"), manifest);
        assert_eq!(cas.get_blob(&blob_a).expect("blob_a"), b"alpha");
        assert_eq!(cas.get_blob(&blob_b).expect("blob_b"), b"beta");
        assert_eq!(
            cas.get_blob(&orphan).expect_err("orphan swept").code,
            "cas.missing"
        );

        cas.release(&root).expect("release root");
        cas.gc(false).expect("gc after release");
        for key in [&manifest_key, &blob_a, &blob_b] {
            assert_eq!(
                cas.get_blob(key).expect_err("swept after release").code,
                "cas.missing"
            );
        }
    }

    #[test]
    fn test_retain_write_patch_keys_rejects_bad_manifest_and_missing_child() {
        use xqua_os::Fs;
        let (fs, clock, faults, home) = sim_home(0);
        let host = Host {
            fs: &fs,
            clock: &clock,
            fp: &faults,
        };
        let cas = Cas::new(&home, &host);
        let root = RootId::parse("wp-bad").expect("root id");

        let missing = BlobKey::parse("0".repeat(64)).expect("key");
        assert_eq!(
            cas.retain_write_patch_keys(&root, std::slice::from_ref(&missing))
                .expect_err("missing manifest")
                .code,
            "cas.root_missing"
        );

        let wrong_domain = cas
            .put_blob(br#"{"domain":"xqua/blob/v1","entries":[]}"#)
            .expect("put wrong domain");
        assert_eq!(
            cas.retain_write_patch_keys(&root, std::slice::from_ref(&wrong_domain))
                .expect_err("wrong domain")
                .code,
            "cas.corrupt"
        );
        // Valid DOMAIN_BLOB object must not be quarantined on schema mismatch.
        assert!(cas.get_blob(&wrong_domain).is_ok());

        let bad_hex = crate::canonical_json(&json!({
            "domain": WRITE_PATCH_DOMAIN,
            "entries": [{
                "op": "created",
                "path": "a",
                "payload": { "kind": "file", "blob": "BAD" }
            }]
        }))
        .expect("json");
        let bad_hex_key = cas.put_blob(&bad_hex).expect("put bad hex");
        assert_eq!(
            cas.retain_write_patch_keys(&root, &[bad_hex_key])
                .expect_err("bad hex64")
                .code,
            "cas.corrupt"
        );

        let missing_blob_field = crate::canonical_json(&json!({
            "domain": WRITE_PATCH_DOMAIN,
            "entries": [{ "op": "created", "path": "a", "payload": { "kind": "file" } }]
        }))
        .expect("json");
        let missing_blob_field_key = cas.put_blob(&missing_blob_field).expect("put missing blob");
        assert_eq!(
            cas.retain_write_patch_keys(&root, &[missing_blob_field_key])
                .expect_err("missing blob field")
                .code,
            "cas.corrupt"
        );

        let missing_child = crate::canonical_json(&json!({
            "domain": WRITE_PATCH_DOMAIN,
            "entries": [{
                "op": "created",
                "path": "a",
                "payload": { "kind": "file", "blob": missing.as_str() }
            }]
        }))
        .expect("json");
        let missing_child_key = cas.put_blob(&missing_child).expect("put missing child");
        assert_eq!(
            cas.retain_write_patch_keys(&root, &[missing_child_key])
                .expect_err("missing child blob")
                .code,
            "cas.root_missing"
        );

        let corrupted_key = cas.put_blob(b"valid").expect("put valid");
        let corrupted_path = cas.object_path("blob", corrupted_key.as_str());
        let mut writer = fs
            .create_writer(&corrupted_path, FileMode::Private)
            .expect("corrupt");
        writer.write_all(b"tampered").expect("write");
        drop(writer);
        assert_eq!(
            cas.retain_write_patch_keys(&root, std::slice::from_ref(&corrupted_key))
                .expect_err("hash mismatch")
                .code,
            "cas.corrupt"
        );
        assert_eq!(
            cas.get_blob(&corrupted_key).expect_err("quarantined").code,
            "cas.missing"
        );
    }
}
