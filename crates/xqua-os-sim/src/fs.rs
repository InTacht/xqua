//! `SimFs`: the xqua `Fs` seam over `xqua_rs::SimEphemeralFs`.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use xqua_os::{
    DirEntry, DirLink, FileMode, FileStat, Fs, FsKind, LockHandle, LockMode, Meta,
    ReadPatchBackend, ReadPatchProbe,
};
use xqua_rs::{EphemeralFsConfig, NodeId, SimEphemeralFs, VirtualFile, VirtualFs};

/// One simulated lock file: at most one exclusive holder or many shared ones.
#[derive(Debug, Default)]
struct LockEntry {
    exclusive: Option<u64>,
    shared: BTreeSet<u64>,
}

/// An in-memory filesystem driven by the xqua-rs ephemeral filesystem.
pub struct SimFs {
    inner: SimEphemeralFs,
    node: NodeId,
    dirs: Mutex<BTreeSet<PathBuf>>,
    files: Mutex<BTreeSet<PathBuf>>,
    readonly: Mutex<BTreeSet<PathBuf>>,
    symlinks: Mutex<BTreeMap<PathBuf, PathBuf>>,
    mtimes: Mutex<BTreeMap<PathBuf, u64>>,
    now_ms: AtomicU64,
    kind: Mutex<FsKind>,
    /// Simulated in-flight locks, keyed by normalized path. This makes shared
    /// and exclusive contention real inside one simulation, exactly as `flock`
    /// contends between two file descriptors of one real process.
    locks: Arc<Mutex<BTreeMap<PathBuf, LockEntry>>>,
    next_lock_id: Arc<AtomicU64>,
    /// Directory entries created (written or renamed into place) whose
    /// parent directory has not been fsynced since: a power loss could drop
    /// them, whoever created them.
    pending: Mutex<BTreeMap<PathBuf, Pending>>,
    /// Per file, the length that reached the cache of the drive but not its medium,
    /// and the interval in which it did.
    written: Mutex<BTreeMap<PathBuf, (u64, u64)>>,
    /// The current interval. A barrier or a flush of the drive starts the next one.
    interval: AtomicU64,
    /// The first interval after the last flush.
    flushed: AtomicU64,
    /// Changes made so far, and the number after which the machine stops.
    steps: Mutex<(u64, Option<u64>)>,
    /// Directories whose next `sync_dir` fails once, as a crash between a
    /// rename and its directory fsync would leave it.
    fail_sync_dir: Mutex<BTreeSet<PathBuf>>,
    /// Per file, the length its last successful `sync_file` covered. A file
    /// absent from the map was never fsynced.
    synced: Mutex<BTreeMap<PathBuf, u64>>,
    /// Simulated ReadPatch syscall tracing probe result.
    read_patch_probe: Mutex<ReadPatchProbe>,
}

/// A directory entry that a power loss can drop.
#[derive(Clone, Debug)]
struct Pending {
    /// The number of the change among all changes.
    step: u64,
    /// The interval of the change: the drive cannot have it from an earlier one.
    since: u64,
    /// The interval in which it reached the cache of the drive.
    written: Option<u64>,
    /// The file that it replaced, which comes back with the loss.
    replaced: Option<Vec<u8>>,
}

/// What a power loss leaves of one file's unsynced suffix
/// ([`SimFs::power_loss`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Suffix {
    /// The bytes survive as written.
    Keep,
    /// The length survives, the bytes read as zeros.
    Zero,
    /// The file ends at its synced length.
    Drop,
    /// The suffix is replaced by these bytes (a partial or damaged survival).
    Edit(Vec<u8>),
}

impl SimFs {
    /// A new simulated filesystem on a local-kind mount.
    pub fn new() -> Self {
        let inner = SimEphemeralFs::new(EphemeralFsConfig::default());
        let node = NodeId("xqua-sim".to_string());
        inner.on_node_create(&node, 0);
        Self {
            inner,
            node,
            dirs: Mutex::new(BTreeSet::new()),
            files: Mutex::new(BTreeSet::new()),
            readonly: Mutex::new(BTreeSet::new()),
            symlinks: Mutex::new(BTreeMap::new()),
            mtimes: Mutex::new(BTreeMap::new()),
            now_ms: AtomicU64::new(1_000_000),
            kind: Mutex::new(FsKind::Local),
            locks: Arc::new(Mutex::new(BTreeMap::new())),
            next_lock_id: Arc::new(AtomicU64::new(0)),
            pending: Mutex::new(BTreeMap::new()),
            written: Mutex::new(BTreeMap::new()),
            interval: AtomicU64::new(0),
            flushed: AtomicU64::new(0),
            steps: Mutex::new((0, None)),
            fail_sync_dir: Mutex::new(BTreeSet::new()),
            synced: Mutex::new(BTreeMap::new()),
            read_patch_probe: Mutex::new(ReadPatchProbe {
                backend: ReadPatchBackend::Unsupported,
                detail: "simulated".to_string(),
            }),
        }
    }

    /// The length of `p` its last `sync_file` covered (0 when never synced).
    pub fn synced_len(&self, p: &Path) -> u64 {
        self.synced
            .lock()
            .expect("synced")
            .get(&vpath(p))
            .copied()
            .unwrap_or(0)
    }

    /// Simulate a power loss that leaves only what is durable. Every entry that is
    /// still pending (created or renamed into place with no `sync_dir` of its
    /// parent since) is dropped, and a file that it replaced comes back. For every
    /// other file with bytes past its synced length, `plan` receives the path and
    /// that unsynced suffix and decides what survives. Afterwards every surviving
    /// byte is durable.
    pub fn power_loss(&self, plan: impl FnMut(&Path, &[u8]) -> Suffix) {
        self.power_loss_in(self.intervals().start, |_| false, plan);
    }

    /// The intervals between barriers in which a power loss can end the work of the
    /// drive: from the one after the last flush to the current one.
    pub fn intervals(&self) -> std::ops::Range<u64> {
        self.flushed.load(Ordering::Acquire)..self.interval.load(Ordering::Acquire) + 1
    }

    /// Entries that a power loss in `interval` may keep or drop, oldest change first.
    pub fn undecided(&self, interval: u64) -> Vec<PathBuf> {
        let pending = self.pending.lock().expect("pending");
        let mut undecided: Vec<_> = pending
            .iter()
            .filter(|(_, entry)| entry.since <= interval)
            .filter(|(_, entry)| entry.written.is_none_or(|written| written >= interval))
            .collect();
        undecided.sort_by_key(|(_, entry)| entry.step);
        undecided
            .into_iter()
            .map(|(path, _)| path.clone())
            .collect()
    }

    /// As [`SimFs::power_loss`], while the drive works on what it got in `interval`.
    /// Of everything before, it has what was synced in any way; of everything after,
    /// nothing. `keep` decides for each entry in between ([`SimFs::undecided`]).
    pub fn power_loss_in(
        &self,
        interval: u64,
        mut keep: impl FnMut(&Path) -> bool,
        mut plan: impl FnMut(&Path, &[u8]) -> Suffix,
    ) {
        let undecided = self.undecided(interval);
        let pending = std::mem::take(&mut *self.pending.lock().expect("pending"));
        for (path, entry) in pending {
            let kept = if undecided.contains(&path) {
                keep(&path)
            } else {
                entry.since <= interval
            };
            if kept {
                continue;
            }
            if self.dirs.lock().expect("dirs").contains(&path) {
                let _ = self.remove_dir_all(&path);
            } else if self.exists(&path) {
                let _ = self.remove_file(&path);
            }
            if let Some(old) = entry.replaced {
                let len = old.len() as u64;
                let _ = self.write_new(&path, &old, FileMode::Private);
                self.synced.lock().expect("synced").insert(path, len);
            }
        }
        self.pending.lock().expect("pending").clear();
        for (path, (len, written)) in std::mem::take(&mut *self.written.lock().expect("written")) {
            if written < interval {
                self.synced.lock().expect("synced").insert(path, len);
            }
        }
        let files: Vec<PathBuf> = self.files.lock().expect("files").iter().cloned().collect();
        for path in files {
            let Ok(bytes) = self.read(&path) else {
                continue;
            };
            let synced = (self.synced_len(&path) as usize).min(bytes.len());
            if synced < bytes.len() {
                let tail = match plan(&path, &bytes[synced..]) {
                    Suffix::Keep => bytes[synced..].to_vec(),
                    Suffix::Zero => vec![0; bytes.len() - synced],
                    Suffix::Drop => Vec::new(),
                    Suffix::Edit(tail) => tail,
                };
                let mut next = bytes[..synced].to_vec();
                next.extend_from_slice(&tail);
                if let Ok(file) = self.inner.create(&self.node, &path.to_string_lossy()) {
                    let _ = file.write_all_at(&next, 0);
                }
            }
            let len = self.read(&path).map(|b| b.len() as u64).unwrap_or(0);
            self.synced.lock().expect("synced").insert(path, len);
        }
        self.flush();
    }

    /// Stop the machine after `steps` more changes: every later one fails, until
    /// [`SimFs::restart`]. A sync counts as a change.
    pub fn stop_after(&self, steps: u64) {
        let mut state = self.steps.lock().expect("steps");
        state.1 = Some(state.0 + steps);
    }

    /// Let changes work again.
    pub fn restart(&self) {
        self.steps.lock().expect("steps").1 = None;
    }

    /// How many changes were made or tried so far.
    pub fn steps(&self) -> u64 {
        self.steps.lock().expect("steps").0
    }

    fn step(&self) -> io::Result<()> {
        let mut state = self.steps.lock().expect("steps");
        if state.1.is_some_and(|end| state.0 >= end) {
            return Err(io::Error::other("the simulated machine has stopped"));
        }
        state.0 += 1;
        Ok(())
    }

    /// Everything that reached the drive becomes durable.
    fn flush(&self) {
        let written = std::mem::take(&mut *self.written.lock().expect("written"));
        let mut synced = self.synced.lock().expect("synced");
        for (path, (len, _)) in written {
            synced.insert(path, len);
        }
        let mut pending = self.pending.lock().expect("pending");
        pending.retain(|_, entry| entry.written.is_none());
        self.flushed.store(self.barrier() + 1, Ordering::Release);
    }

    /// Start the next interval and return the one that ends.
    fn barrier(&self) -> u64 {
        self.interval.fetch_add(1, Ordering::AcqRel)
    }

    fn write_out(&self, p: &Path) -> io::Result<()> {
        let file = self.inner.open_read(&self.node, &key(p)?)?;
        file.sync_all()?;
        let state = (file.metadata()?.len, self.interval.load(Ordering::Acquire));
        self.written
            .lock()
            .expect("written")
            .insert(vpath(p), state);
        Ok(())
    }

    /// Bring the entries of `dir` to the drive.
    fn write_out_dir(&self, dir: &Path) -> io::Result<()> {
        let dir = vpath(dir);
        let mut failing = self.fail_sync_dir.lock().expect("fail sync dir");
        if failing.remove(&dir) {
            return Err(io::Error::other("injected directory fsync failure"));
        }
        let interval = self.interval.load(Ordering::Acquire);
        for (path, entry) in self.pending.lock().expect("pending").iter_mut() {
            if path.parent() == Some(dir.as_path()) {
                entry.written.get_or_insert(interval);
            }
        }
        Ok(())
    }

    fn unsynced(&self, vp: &Path) {
        self.synced.lock().expect("synced").remove(vp);
        self.written.lock().expect("written").remove(vp);
    }

    /// Make the next `sync_dir` of `dir` fail once without syncing.
    pub fn fail_sync_dir_once(&self, dir: &Path) {
        self.fail_sync_dir
            .lock()
            .expect("fail sync dir")
            .insert(vpath(dir));
    }

    /// True when `p` exists and its directory entry survives a power loss:
    /// its parent was fsynced after the entry was created.
    pub fn entry_durable(&self, p: &Path) -> bool {
        self.exists(p)
            && !self
                .pending
                .lock()
                .expect("pending")
                .contains_key(&vpath(p))
    }

    fn created(&self, vp: &Path) {
        self.entry_changed(vp, None);
    }

    fn entry_changed(&self, vp: &Path, replaced: Option<Vec<u8>>) {
        let entry = Pending {
            step: self.steps(),
            since: self.interval.load(Ordering::Acquire),
            written: None,
            replaced,
        };
        let mut pending = self.pending.lock().expect("pending");
        pending.insert(vp.to_path_buf(), entry);
    }

    /// A new simulated filesystem reporting the given mount kind.
    pub fn with_fs_kind(kind: FsKind) -> Self {
        let fs = Self::new();
        fs.set_fs_kind(kind);
        fs
    }

    /// Override the mount classification.
    pub fn set_fs_kind(&self, kind: FsKind) {
        *self.kind.lock().expect("kind") = kind;
    }

    /// A new simulated filesystem reporting the given ReadPatch probe result.
    pub fn with_read_patch_probe(probe: impl Into<ReadPatchProbe>) -> Self {
        let fs = Self::new();
        fs.set_read_patch_probe(probe);
        fs
    }

    /// Override the ReadPatch probe result.
    pub fn set_read_patch_probe(&self, probe: impl Into<ReadPatchProbe>) {
        *self.read_patch_probe.lock().expect("read_patch_probe") = probe.into();
    }

    /// Advance the simulated wall clock used for file mtimes.
    pub fn advance_ms(&self, ms: u64) {
        self.now_ms.fetch_add(ms, Ordering::AcqRel);
    }

    /// Current simulated wall clock in milliseconds.
    pub fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::Acquire)
    }

    /// True when a path exists as a file, directory, or link.
    pub fn exists(&self, p: &Path) -> bool {
        let vp = vpath(p);
        self.dirs.lock().expect("dirs").contains(&vp)
            || self.files.lock().expect("files").contains(&vp)
            || self.symlinks.lock().expect("links").contains_key(&vp)
    }

    /// Insert a simulated symlink entry for tests.
    pub fn add_symlink(&self, link: &Path, target: &Path) -> io::Result<()> {
        let vp = vpath(link);
        self.ensure_parent(&vp)?;
        self.symlinks
            .lock()
            .expect("links")
            .insert(vp.clone(), target.to_path_buf());
        self.touch(&vp);
        Ok(())
    }

    fn ensure_parent(&self, vp: &Path) -> io::Result<()> {
        let Some(parent) = vp.parent() else {
            return Ok(());
        };
        let mut dirs = self.dirs.lock().expect("dirs");
        let mut mtimes = self.mtimes.lock().expect("mtimes");
        let mut acc = PathBuf::new();
        for component in parent.components() {
            if let Component::Normal(name) = component {
                acc.push(name);
                dirs.insert(acc.clone());
                mtimes.insert(acc.clone(), self.now_ms());
            }
        }
        Ok(())
    }

    fn touch(&self, vp: &Path) {
        self.mtimes
            .lock()
            .expect("mtimes")
            .insert(vp.to_path_buf(), self.now_ms());
    }
}

impl Default for SimFs {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for SimFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimFs")
            .field("files", &self.files.lock().map(|s| s.len()).unwrap_or(0))
            .finish()
    }
}

impl Fs for SimFs {
    fn read(&self, p: &Path) -> io::Result<Vec<u8>> {
        self.inner.read(&self.node, &key(p)?)
    }

    fn open_read(&self, p: &Path) -> io::Result<Box<dyn Read>> {
        let file = self.inner.open_read(&self.node, &key(p)?)?;
        Ok(Box::new(SimReader { file, offset: 0 }))
    }

    fn read_dir(&self, p: &Path) -> io::Result<Vec<DirEntry>> {
        let vp = vpath(p);
        if !self.dirs.lock().expect("dirs").contains(&vp) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "directory not found",
            ));
        }
        let mut seen: BTreeMap<String, bool> = BTreeMap::new();
        for dir in self.dirs.lock().expect("dirs").iter() {
            if dir.parent() == Some(vp.as_path())
                && let Some(name) = dir.file_name()
            {
                seen.insert(name.to_string_lossy().into_owned(), true);
            }
        }
        for file in self.files.lock().expect("files").iter() {
            if file.parent() == Some(vp.as_path())
                && let Some(name) = file.file_name()
            {
                seen.insert(name.to_string_lossy().into_owned(), false);
            }
        }
        for link in self.symlinks.lock().expect("links").keys() {
            if link.parent() == Some(vp.as_path())
                && let Some(name) = link.file_name()
            {
                seen.insert(name.to_string_lossy().into_owned(), false);
            }
        }
        Ok(seen
            .into_iter()
            .map(|(name, is_dir)| DirEntry { name, is_dir })
            .collect())
    }

    fn file_stat(&self, path: &Path) -> io::Result<Option<FileStat>> {
        let vp = vpath(path);
        if vp.as_os_str().is_empty() || !self.exists(&vp) {
            return Ok(None);
        }
        let meta = self.metadata(&vp)?;
        let is_symlink = self.symlinks.lock().expect("links").contains_key(&vp);
        let mtime_ns = meta
            .modified_ms
            .map(|ms| i128::from(ms).saturating_mul(1_000_000))
            .unwrap_or(0);
        Ok(Some(FileStat {
            dev: 1,
            ino: stable_ino(&vp),
            size: meta.len,
            mtime_ns,
            ctime_ns: mtime_ns,
            is_dir: meta.is_dir && !is_symlink,
            is_symlink,
            mode: if is_symlink {
                0o777
            } else if meta.is_dir {
                0o755
            } else {
                0o644
            },
        }))
    }

    fn metadata(&self, p: &Path) -> io::Result<Meta> {
        let vp = vpath(p);
        let modified_ms = self.mtimes.lock().expect("mtimes").get(&vp).copied();
        if self.dirs.lock().expect("dirs").contains(&vp) {
            return Ok(Meta {
                len: 0,
                is_dir: true,
                readonly: self.readonly.lock().expect("ro").contains(&vp),
                modified_ms,
            });
        }
        if self.symlinks.lock().expect("links").contains_key(&vp) {
            return Ok(Meta {
                len: 0,
                is_dir: false,
                readonly: false,
                modified_ms,
            });
        }
        let meta = self.inner.metadata(&self.node, &key(p)?)?;
        Ok(Meta {
            len: meta.len,
            is_dir: meta.is_dir,
            readonly: self.readonly.lock().expect("ro").contains(&vp),
            modified_ms,
        })
    }

    fn is_symlink(&self, p: &Path) -> io::Result<bool> {
        Ok(self.symlinks.lock().expect("links").contains_key(&vpath(p)))
    }

    fn is_regular_file(&self, p: &Path) -> io::Result<bool> {
        Ok(self.files.lock().expect("files").contains(&vpath(p)))
    }

    fn read_link(&self, p: &Path) -> io::Result<PathBuf> {
        let vp = vpath(p);
        if let Some(target) = self.symlinks.lock().expect("links").get(&vp) {
            return Ok(target.clone());
        }
        if self.files.lock().expect("files").contains(&vp)
            || self.dirs.lock().expect("dirs").contains(&vp)
        {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a symlink"));
        }
        Err(io::Error::new(io::ErrorKind::NotFound, "path not found"))
    }

    fn create_symlink(&self, target: &Path, link: &Path) -> io::Result<()> {
        self.step()?;
        let vp = vpath(link);
        if vp.as_os_str().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty simulated path",
            ));
        }
        if self.exists(&vp) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "path already exists",
            ));
        }
        self.ensure_parent(&vp)?;
        self.symlinks
            .lock()
            .expect("links")
            .insert(vp.clone(), target.to_path_buf());
        self.touch(&vp);
        self.created(&vp);
        Ok(())
    }

    fn create_dir_link(&self, src: &Path, dst: &Path) -> io::Result<DirLink> {
        self.create_symlink(src, dst)?;
        if cfg!(windows) {
            Ok(DirLink::Junction)
        } else {
            Ok(DirLink::Symlink)
        }
    }

    fn create_dir_all(&self, p: &Path) -> io::Result<()> {
        self.step()?;
        let vp = vpath(p);
        let mut dirs = self.dirs.lock().expect("dirs");
        let mut mtimes = self.mtimes.lock().expect("mtimes");
        let mut acc = PathBuf::new();
        for component in vp.components() {
            if let Component::Normal(name) = component {
                acc.push(name);
                dirs.insert(acc.clone());
                mtimes.insert(acc.clone(), self.now_ms());
            }
        }
        Ok(())
    }

    fn write_new(&self, p: &Path, bytes: &[u8], mode: FileMode) -> io::Result<()> {
        self.step()?;
        let vp = vpath(p);
        if self.files.lock().expect("files").contains(&vp) {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "file exists"));
        }
        self.ensure_parent(&vp)?;
        let file = self.inner.create(&self.node, &key(p)?)?;
        file.write_all_at(bytes, 0)?;
        self.files.lock().expect("files").insert(vp.clone());
        if mode.is_readonly() {
            self.readonly.lock().expect("ro").insert(vp.clone());
        }
        self.touch(&vp);
        self.created(&vp);
        self.unsynced(&vp);
        Ok(())
    }

    fn create_writer(&self, p: &Path, mode: FileMode) -> io::Result<Box<dyn Write>> {
        self.step()?;
        let vp = vpath(p);
        self.ensure_parent(&vp)?;
        let file = self.inner.create(&self.node, &key(p)?)?;
        self.files.lock().expect("files").insert(vp.clone());
        if mode.is_readonly() {
            self.readonly.lock().expect("ro").insert(vp.clone());
        }
        self.touch(&vp);
        self.created(&vp);
        self.unsynced(&vp);
        Ok(Box::new(SimWriter { file, offset: 0 }))
    }

    fn append(&self, p: &Path, bytes: &[u8]) -> io::Result<()> {
        self.step()?;
        let vp = vpath(p);
        self.ensure_parent(&vp)?;
        let existing = if self.files.lock().expect("files").contains(&vp) {
            self.inner.read(&self.node, &key(p)?)?
        } else {
            Vec::new()
        };
        let file = self.inner.open_rw(&self.node, &key(p)?, true, false)?;
        file.write_all_at(bytes, existing.len() as u64)?;
        self.files.lock().expect("files").insert(vp.clone());
        self.touch(&vp);
        Ok(())
    }

    fn truncate(&self, p: &Path, len: u64) -> io::Result<()> {
        self.step()?;
        let vp = vpath(p);
        let bytes = self.inner.read(&self.node, &key(p)?)?;
        if (len as usize) > bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the simulated truncate only shortens",
            ));
        }
        // The same file (its directory entry and pending state are kept),
        // shorter: a later power loss cannot bring the cut bytes back.
        let file = self.inner.create(&self.node, &key(p)?)?;
        file.write_all_at(&bytes[..len as usize], 0)?;
        let mut synced = self.synced.lock().expect("synced");
        if let Some(covered) = synced.get_mut(&vp) {
            *covered = (*covered).min(len);
        }
        if let Some((covered, _)) = self.written.lock().expect("written").get_mut(&vp) {
            *covered = (*covered).min(len);
        }
        self.touch(&vp);
        Ok(())
    }

    fn sync_file(&self, p: &Path) -> io::Result<()> {
        self.step()?;
        self.write_out(p)?;
        self.flush();
        Ok(())
    }

    fn sync_dir(&self, p: &Path) -> io::Result<()> {
        self.step()?;
        self.write_out_dir(p)?;
        self.flush();
        Ok(())
    }

    fn sync_file_ordered(&self, p: &Path) -> io::Result<()> {
        self.step()?;
        self.write_out(p)?;
        self.barrier();
        Ok(())
    }

    fn sync_file_written(&self, p: &Path) -> io::Result<()> {
        self.step()?;
        self.write_out(p)
    }

    fn sync_dir_ordered(&self, p: &Path) -> io::Result<()> {
        self.step()?;
        self.write_out_dir(p)?;
        self.barrier();
        Ok(())
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.step()?;
        let from_v = vpath(from);
        let to_v = vpath(to);
        self.ensure_parent(&to_v)?;
        if self.dirs.lock().expect("dirs").contains(&from_v) {
            if from_v == to_v {
                return Ok(());
            }
            let child_files: Vec<PathBuf> = self
                .files
                .lock()
                .expect("files")
                .iter()
                .filter(|p| p.starts_with(&from_v))
                .cloned()
                .collect();
            for old_f in &child_files {
                let rel = old_f.strip_prefix(&from_v).expect("prefix");
                let new_f = to_v.join(rel);
                self.inner.rename(&self.node, &key(old_f)?, &key(&new_f)?)?;
            }
            {
                let mut files = self.files.lock().expect("files");
                for old_f in &child_files {
                    let rel = old_f.strip_prefix(&from_v).expect("prefix");
                    let new_f = to_v.join(rel);
                    files.remove(old_f);
                    files.insert(new_f);
                }
            }
            let child_dirs: Vec<PathBuf> = self
                .dirs
                .lock()
                .expect("dirs")
                .iter()
                .filter(|p| *p == &from_v || p.starts_with(&from_v))
                .cloned()
                .collect();
            {
                let mut dirs = self.dirs.lock().expect("dirs");
                for old_d in &child_dirs {
                    let rel = old_d.strip_prefix(&from_v).expect("prefix");
                    let new_d = if rel.as_os_str().is_empty() {
                        to_v.clone()
                    } else {
                        to_v.join(rel)
                    };
                    dirs.remove(old_d);
                    dirs.insert(new_d);
                }
            }
            let child_links: Vec<(PathBuf, PathBuf)> = self
                .symlinks
                .lock()
                .expect("links")
                .iter()
                .filter(|(p, _)| p.starts_with(&from_v))
                .map(|(p, t)| (p.clone(), t.clone()))
                .collect();
            {
                let mut links = self.symlinks.lock().expect("links");
                for (old_l, target) in child_links {
                    let rel = old_l.strip_prefix(&from_v).expect("prefix");
                    links.remove(&old_l);
                    links.insert(to_v.join(rel), target);
                }
            }
            rekey_set(&mut self.readonly.lock().expect("ro"), &from_v, &to_v);
            rekey_map(&mut self.mtimes.lock().expect("mtimes"), &from_v, &to_v);
            rekey_map(&mut self.synced.lock().expect("synced"), &from_v, &to_v);
            rekey_map(&mut self.written.lock().expect("written"), &from_v, &to_v);
            rekey_map(&mut self.pending.lock().expect("pending"), &from_v, &to_v);
            self.created(&to_v);
            self.touch(&to_v);
            return Ok(());
        }
        let replaced = match self.pending.lock().expect("pending").get(&to_v) {
            Some(entry) => entry.replaced.clone(),
            None => self.read(to).ok(),
        };
        self.inner.rename(&self.node, &key(from)?, &key(to)?)?;
        if self.files.lock().expect("files").remove(&from_v) {
            self.files.lock().expect("files").insert(to_v.clone());
        }
        if let Some(target) = self.symlinks.lock().expect("links").remove(&from_v) {
            self.symlinks
                .lock()
                .expect("links")
                .insert(to_v.clone(), target);
        }
        if self.readonly.lock().expect("ro").remove(&from_v) {
            self.readonly.lock().expect("ro").insert(to_v.clone());
        }
        self.touch(&to_v);
        self.unsynced(&to_v);
        rekey_map(&mut self.synced.lock().expect("synced"), &from_v, &to_v);
        rekey_map(&mut self.written.lock().expect("written"), &from_v, &to_v);
        self.pending.lock().expect("pending").remove(&from_v);
        self.entry_changed(&to_v, replaced);
        Ok(())
    }

    fn remove_file(&self, p: &Path) -> io::Result<()> {
        self.step()?;
        let vp = vpath(p);
        if self.symlinks.lock().expect("links").remove(&vp).is_some() {
            self.mtimes.lock().expect("mtimes").remove(&vp);
            self.pending.lock().expect("pending").remove(&vp);
            return Ok(());
        }
        self.inner.remove_file(&self.node, &key(p)?)?;
        self.files.lock().expect("files").remove(&vp);
        self.readonly.lock().expect("ro").remove(&vp);
        self.mtimes.lock().expect("mtimes").remove(&vp);
        self.pending.lock().expect("pending").remove(&vp);
        self.unsynced(&vp);
        Ok(())
    }

    fn remove_dir_all(&self, p: &Path) -> io::Result<()> {
        self.step()?;
        let vp = vpath(p);
        if !self.dirs.lock().expect("dirs").contains(&vp) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "directory not found",
            ));
        }
        let child_files: Vec<PathBuf> = self
            .files
            .lock()
            .expect("files")
            .iter()
            .filter(|f| f.starts_with(&vp))
            .cloned()
            .collect();
        for f in &child_files {
            let _ = self.inner.remove_file(&self.node, &key(f)?);
        }
        self.files
            .lock()
            .expect("files")
            .retain(|f| !f.starts_with(&vp));
        self.dirs
            .lock()
            .expect("dirs")
            .retain(|d| d != &vp && !d.starts_with(&vp));
        self.symlinks
            .lock()
            .expect("links")
            .retain(|l, _| !l.starts_with(&vp));
        self.readonly
            .lock()
            .expect("ro")
            .retain(|r| r != &vp && !r.starts_with(&vp));
        self.mtimes
            .lock()
            .expect("mtimes")
            .retain(|m, _| m != &vp && !m.starts_with(&vp));
        self.pending
            .lock()
            .expect("pending")
            .retain(|e, _| e != &vp && !e.starts_with(&vp));
        self.written
            .lock()
            .expect("written")
            .retain(|w, _| w != &vp && !w.starts_with(&vp));
        self.synced
            .lock()
            .expect("synced")
            .retain(|s, _| s != &vp && !s.starts_with(&vp));
        Ok(())
    }

    fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()> {
        let bytes = self.read(from)?;
        self.write_new(to, &bytes, FileMode::Private)
    }

    fn set_readonly(&self, p: &Path, on: bool) -> io::Result<()> {
        self.step()?;
        let vp = vpath(p);
        if on {
            self.readonly.lock().expect("ro").insert(vp);
        } else {
            self.readonly.lock().expect("ro").remove(&vp);
        }
        Ok(())
    }

    fn fs_kind(&self, _p: &Path) -> io::Result<FsKind> {
        Ok(*self.kind.lock().expect("kind"))
    }

    fn read_patch_probe(&self) -> ReadPatchProbe {
        self.read_patch_probe
            .lock()
            .expect("read_patch_probe")
            .clone()
    }

    fn open_lock(&self, p: &Path) -> io::Result<Box<dyn LockHandle>> {
        let vp = vpath(p);
        self.ensure_parent(&vp)?;
        let id = self.next_lock_id.fetch_add(1, Ordering::AcqRel) + 1;
        Ok(Box::new(SimLock {
            locks: Arc::clone(&self.locks),
            path: vp,
            id,
            held: false,
        }))
    }
}

fn rekey_set(set: &mut BTreeSet<PathBuf>, from: &Path, to: &Path) {
    let matched: Vec<PathBuf> = set
        .iter()
        .filter(|p| *p == from || p.starts_with(from))
        .cloned()
        .collect();
    for old in matched {
        set.remove(&old);
        let rel = old.strip_prefix(from).expect("prefix");
        let next = if rel.as_os_str().is_empty() {
            to.to_path_buf()
        } else {
            to.join(rel)
        };
        set.insert(next);
    }
}

fn rekey_map<V>(map: &mut BTreeMap<PathBuf, V>, from: &Path, to: &Path) {
    let keys: Vec<PathBuf> = map
        .keys()
        .filter(|p| *p == from || p.starts_with(from))
        .cloned()
        .collect();
    for old in keys {
        if let Some(val) = map.remove(&old) {
            let rel = old.strip_prefix(from).expect("prefix");
            let next = if rel.as_os_str().is_empty() {
                to.to_path_buf()
            } else {
                to.join(rel)
            };
            map.insert(next, val);
        }
    }
}

fn stable_ino(path: &Path) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in path.to_string_lossy().as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn vpath(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in p.components() {
        match component {
            Component::Normal(name) => out.push(name),
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
        }
    }
    out
}

fn key(p: &Path) -> io::Result<String> {
    let vp = vpath(p);
    if vp.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty simulated path",
        ));
    }
    Ok(vp.to_string_lossy().into_owned())
}

struct SimReader {
    file: Arc<dyn VirtualFile>,
    offset: u64,
}

impl Read for SimReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.file.read_at(buf, self.offset)?;
        self.offset += read as u64;
        Ok(read)
    }
}

struct SimWriter {
    file: Arc<dyn VirtualFile>,
    offset: u64,
}

impl Write for SimWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write_all_at(buf, self.offset)?;
        self.offset += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct SimLock {
    locks: Arc<Mutex<BTreeMap<PathBuf, LockEntry>>>,
    path: PathBuf,
    id: u64,
    held: bool,
}

impl LockHandle for SimLock {
    fn try_acquire(&mut self, mode: LockMode) -> io::Result<bool> {
        if self.held {
            return Ok(true);
        }
        let mut table = self.locks.lock().expect("locks");
        let entry = table.entry(self.path.clone()).or_default();
        let free = match mode {
            LockMode::Exclusive => entry.exclusive.is_none() && entry.shared.is_empty(),
            LockMode::Shared => entry.exclusive.is_none(),
        };
        if !free {
            return Ok(false);
        }
        match mode {
            LockMode::Exclusive => entry.exclusive = Some(self.id),
            LockMode::Shared => {
                entry.shared.insert(self.id);
            }
        }
        self.held = true;
        Ok(true)
    }

    fn release(&mut self) -> io::Result<()> {
        if !self.held {
            return Ok(());
        }
        let mut table = self.locks.lock().expect("locks");
        if let Some(entry) = table.get_mut(&self.path) {
            if entry.exclusive == Some(self.id) {
                entry.exclusive = None;
            }
            entry.shared.remove(&self.id);
            if entry.exclusive.is_none() && entry.shared.is_empty() {
                table.remove(&self.path);
            }
        }
        self.held = false;
        Ok(())
    }
}

impl Drop for SimLock {
    fn drop(&mut self) {
        // A simulated process crash unwinds or returns through the operation,
        // so the handle drops here and the lock is released, just as the OS
        // releases a dead process's flock.
        let _ = self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symlink_create_read_and_errors() {
        let fs = SimFs::new();
        let link = Path::new("/wt/src/link.rs");
        let target = Path::new("lib.rs");
        fs.create_symlink(target, link).expect("create symlink");
        assert!(fs.is_symlink(link).expect("is_symlink"));
        assert!(!fs.is_regular_file(link).expect("not regular file"));
        assert_eq!(fs.read_link(link).expect("read_link"), target);

        let err = fs
            .create_symlink(target, link)
            .expect_err("duplicate symlink");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);

        let missing = fs
            .read_link(Path::new("/wt/missing"))
            .expect_err("missing link");
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);

        let reg = Path::new("/wt/src/lib.rs");
        fs.write_new(reg, b"pub fn x() {}\n", FileMode::Private)
            .expect("write file");
        let not_link = fs.read_link(reg).expect_err("regular file read_link");
        assert_eq!(not_link.kind(), io::ErrorKind::InvalidInput);

        fs.sync_dir(Path::new("/wt/src")).expect("sync dir");
        assert!(fs.entry_durable(link));

        let transient = Path::new("/wt/src/transient");
        fs.create_symlink(target, transient).expect("transient");
        fs.power_loss(|_, _| Suffix::Keep);
        assert!(fs.is_symlink(link).expect("durable kept"));
        assert!(!fs.is_symlink(transient).expect("unsynced dropped"));
    }

    #[test]
    fn dir_link_create_read_and_errors() {
        let fs = SimFs::new();
        let src = Path::new("/home/build/js/store/pkg01");
        let dst = Path::new("/home/build/js/nm/key01/node_modules/pkg");
        fs.create_dir_all(src).expect("mkdir src");
        let kind = fs.create_dir_link(src, dst).expect("create_dir_link");
        if cfg!(windows) {
            assert_eq!(kind, DirLink::Junction);
        } else {
            assert_eq!(kind, DirLink::Symlink);
        }
        assert!(fs.is_symlink(dst).expect("is_symlink"));
        assert_eq!(fs.read_link(dst).expect("read_link"), src);

        let dup = fs
            .create_dir_link(src, dst)
            .expect_err("duplicate dir link");
        assert_eq!(dup.kind(), io::ErrorKind::AlreadyExists);

        let empty = fs
            .create_dir_link(src, Path::new("/"))
            .expect_err("empty vpath");
        assert_eq!(empty.kind(), io::ErrorKind::InvalidInput);
    }
}
