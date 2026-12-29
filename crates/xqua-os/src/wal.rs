//! The write-ahead barrier: no run side effect before its journal frames are
//! durable.
//!
//! A dev run appends its journal frames unsynced and registers the fsync that
//! makes them durable as the pending commit. Every effect of the run (a seam
//! fsync, a process spawn, a trash move, a destructive change) first calls
//! the barrier, which runs that commit once. The one [`WriteAhead`] of a
//! process is a local of the command that owns the run; there is no global.

use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Condvar, Mutex, MutexGuard},
};

use crate::{
    Error, Result,
    seam::{DirEntry, FileMode, Fs, FsKind, LockHandle, Meta},
};

/// The fsync that makes deferred frames durable. It takes no ranked lock.
pub type Commit = Box<dyn FnOnce(&dyn Fs) -> Result<()> + Send>;

enum State {
    /// Nothing was ever deferred: a barrier call here is a bug in the caller
    /// (an effect before `build.requested`).
    Unarmed,
    /// Every deferred frame is durable.
    Done,
    /// Frames sit unsynced; the commit makes them durable.
    Pending(Commit),
    /// A commit is running outside the mutex.
    Running,
    /// A commit failed. Sticky: the frames may be lost, so every later
    /// effect is refused.
    Failed(Error),
}

/// The barrier state machine: one mutex, one condvar.
pub struct WriteAhead {
    state: Mutex<State>,
    changed: Condvar,
}

impl Default for WriteAhead {
    fn default() -> Self {
        Self::new()
    }
}

/// Turns a commit that panics into `Failed`, so waiters never hang.
struct Finish<'a> {
    wal: &'a WriteAhead,
    result: Option<Result<()>>,
}

impl Drop for Finish<'_> {
    fn drop(&mut self) {
        let next = match self.result.take() {
            Some(Ok(())) => State::Done,
            Some(Err(error)) => State::Failed(failed(&error.message)),
            None => State::Failed(failed("the journal commit panicked")),
        };
        *self.wal.guard() = next;
        self.wal.changed.notify_all();
    }
}

fn failed(why: &str) -> Error {
    Error::operational(
        "journal.barrier_failed",
        format!("the run journal could not be made durable, no further effect runs: {why}"),
    )
}

impl WriteAhead {
    /// A barrier with nothing deferred yet.
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State::Unarmed),
            changed: Condvar::new(),
        }
    }

    fn guard(&self) -> MutexGuard<'_, State> {
        // A poisoned mutex means a deferred append panicked; the state it
        // left is still a valid one.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Wait out a running commit and refuse after a failed one.
    fn settled(&self) -> Result<MutexGuard<'_, State>> {
        let mut state = self.guard();
        loop {
            match &*state {
                State::Running => {
                    state = self.changed.wait(state).unwrap_or_else(|e| e.into_inner());
                }
                State::Failed(error) => return Err(error.clone()),
                _ => return Ok(state),
            }
        }
    }

    /// Run `append` (which writes frames unsynced and returns their commit)
    /// with the mutex held, so no barrier passes between a frame landing in
    /// the page cache and the state becoming pending. The new commit replaces
    /// a pending one: an fsync covers every earlier append to its file.
    pub fn defer<T>(&self, append: impl FnOnce() -> Result<(T, Commit)>) -> Result<T> {
        let mut state = self.settled()?;
        let (value, commit) = append()?;
        *state = State::Pending(commit);
        Ok(value)
    }

    fn run(&self, raw: &dyn Fs, mut state: MutexGuard<'_, State>, commit: Commit) -> Result<()> {
        *state = State::Running;
        drop(state);
        let mut finish = Finish {
            wal: self,
            result: None,
        };
        let result = commit(raw);
        finish.result = Some(result.clone());
        drop(finish);
        result.map_err(|error| failed(&error.message))
    }

    /// Make every deferred frame durable before an effect. A no-op when
    /// nothing is pending.
    pub fn barrier(&self, raw: &dyn Fs) -> Result<()> {
        let mut state = self.settled()?;
        match std::mem::replace(&mut *state, State::Done) {
            State::Pending(commit) => self.run(raw, state, commit),
            State::Unarmed => {
                *state = State::Unarmed;
                Err(Error::invariant(
                    "journal.barrier_unarmed",
                    "an effect ran before the run's first journal frame was appended",
                ))
            }
            _ => Ok(()),
        }
    }

    /// Run `commit` now (a durable append). It replaces a pending commit.
    pub fn commit_now(&self, raw: &dyn Fs, commit: Commit) -> Result<()> {
        let state = self.settled()?;
        self.run(raw, state, commit)
    }

    /// The sticky failure, when a commit failed.
    pub fn failure(&self) -> Option<Error> {
        match &*self.guard() {
            State::Failed(error) => Some(error.clone()),
            _ => None,
        }
    }

    /// True while no deferred frame has armed the barrier yet.
    pub fn is_unarmed(&self) -> bool {
        matches!(&*self.guard(), State::Unarmed)
    }
}

/// Run the barrier of `fs` when it carries one. Code that performs an effect
/// outside the seam (a spawn, a `std::fs` removal) calls this first.
pub fn barrier(fs: &dyn Fs) -> Result<()> {
    match fs.write_ahead() {
        Some((wal, raw)) => wal.barrier(raw),
        None => Ok(()),
    }
}

/// Proof that the host defers: the only way to call a deferred append. Built
/// only by `Host::deferred`.
pub struct Deferred<'a> {
    wal: &'a WriteAhead,
    raw: &'a dyn Fs,
}

impl<'a> Deferred<'a> {
    pub(crate) fn new(wal: &'a WriteAhead, raw: &'a dyn Fs) -> Self {
        Self { wal, raw }
    }

    /// The barrier the deferred frames are registered with.
    pub fn wal(&self) -> &'a WriteAhead {
        self.wal
    }

    /// The undecorated seam the commit runs on.
    pub fn raw(&self) -> &'a dyn Fs {
        self.raw
    }
}

/// An `Fs` decorator: every seam fsync runs the barrier first.
pub struct WalFs<'a> {
    raw: &'a dyn Fs,
    wal: &'a WriteAhead,
}

impl<'a> WalFs<'a> {
    /// Decorate `raw` with `wal`.
    pub fn new(raw: &'a dyn Fs, wal: &'a WriteAhead) -> Self {
        Self { raw, wal }
    }

    fn before_sync(&self) -> io::Result<()> {
        self.wal.barrier(self.raw).map_err(io::Error::other)
    }
}

impl Fs for WalFs<'_> {
    fn read(&self, p: &Path) -> io::Result<Vec<u8>> {
        self.raw.read(p)
    }
    fn open_read(&self, p: &Path) -> io::Result<Box<dyn Read>> {
        self.raw.open_read(p)
    }
    fn read_range(&self, p: &Path, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        self.raw.read_range(p, offset, len)
    }
    fn read_dir(&self, p: &Path) -> io::Result<Vec<DirEntry>> {
        self.raw.read_dir(p)
    }
    fn read_dir_strict(&self, p: &Path) -> io::Result<Vec<DirEntry>> {
        self.raw.read_dir_strict(p)
    }
    fn metadata(&self, p: &Path) -> io::Result<Meta> {
        self.raw.metadata(p)
    }
    fn file_stat(&self, path: &Path) -> io::Result<Option<crate::FileStat>> {
        self.raw.file_stat(path)
    }
    fn is_symlink(&self, p: &Path) -> io::Result<bool> {
        self.raw.is_symlink(p)
    }
    fn is_regular_file(&self, p: &Path) -> io::Result<bool> {
        self.raw.is_regular_file(p)
    }
    fn create_dir_link(&self, src: &Path, dst: &Path) -> io::Result<crate::DirLink> {
        self.raw.create_dir_link(src, dst)
    }
    fn create_dir_all(&self, p: &Path) -> io::Result<()> {
        self.raw.create_dir_all(p)
    }
    fn write_new(&self, p: &Path, bytes: &[u8], mode: FileMode) -> io::Result<()> {
        self.raw.write_new(p, bytes, mode)
    }
    fn create_writer(&self, p: &Path, mode: FileMode) -> io::Result<Box<dyn Write>> {
        self.raw.create_writer(p, mode)
    }
    fn append(&self, p: &Path, bytes: &[u8]) -> io::Result<()> {
        self.raw.append(p, bytes)
    }
    fn truncate(&self, p: &Path, len: u64) -> io::Result<()> {
        self.raw.truncate(p, len)
    }
    fn sync_file(&self, p: &Path) -> io::Result<()> {
        self.before_sync()?;
        self.raw.sync_file(p)
    }
    fn sync_dir(&self, p: &Path) -> io::Result<()> {
        self.before_sync()?;
        self.raw.sync_dir(p)
    }
    fn sync_file_ordered(&self, p: &Path) -> io::Result<()> {
        self.before_sync()?;
        self.raw.sync_file_ordered(p)
    }
    fn sync_file_written(&self, p: &Path) -> io::Result<()> {
        self.before_sync()?;
        self.raw.sync_file_written(p)
    }
    fn sync_dir_ordered(&self, p: &Path) -> io::Result<()> {
        self.before_sync()?;
        self.raw.sync_dir_ordered(p)
    }
    // The confirm makes durable a root entry whose bytes existed before
    // the run, so it is not an effect and does not fire the barrier.
    fn confirm_dir(&self, dir: &Path) -> io::Result<Box<dyn FnOnce() -> io::Result<()> + Send>> {
        self.raw.confirm_dir(dir)
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.raw.rename(from, to)
    }
    fn remove_file(&self, p: &Path) -> io::Result<()> {
        self.raw.remove_file(p)
    }
    fn remove_dir_all(&self, p: &Path) -> io::Result<()> {
        self.raw.remove_dir_all(p)
    }
    fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.raw.hard_link(from, to)
    }
    fn set_readonly(&self, p: &Path, on: bool) -> io::Result<()> {
        self.raw.set_readonly(p, on)
    }
    fn fs_kind(&self, p: &Path) -> io::Result<FsKind> {
        self.raw.fs_kind(p)
    }
    fn canonicalize(&self, p: &Path) -> io::Result<PathBuf> {
        self.raw.canonicalize(p)
    }
    fn open_lock(&self, p: &Path) -> io::Result<Box<dyn LockHandle>> {
        self.raw.open_lock(p)
    }
    fn file_mode(&self, p: &Path) -> io::Result<Option<u32>> {
        self.raw.file_mode(p)
    }
    fn set_file_mode(&self, p: &Path, bits: u32) -> io::Result<()> {
        self.raw.set_file_mode(p, bits)
    }
    fn write_below(
        &self,
        root: Option<&Path>,
        dst: &Path,
        bytes: &[u8],
        mode: u32,
    ) -> io::Result<()> {
        self.before_sync()?;
        self.raw.write_below(root, dst, bytes, mode)
    }
    fn remove_below(&self, root: &Path, path: &Path) -> io::Result<()> {
        self.raw.remove_below(root, path)
    }
    fn read_patch_probe(&self) -> crate::readpatch::ReadPatchProbe {
        self.raw.read_patch_probe()
    }
    fn write_ahead(&self) -> Option<(&WriteAhead, &dyn Fs)> {
        Some((self.wal, self.raw))
    }
}
