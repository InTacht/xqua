//! The `Fs`, `Clock`, and `Failpoints` test seam. Every production crate takes
//! a [`Host`] for file, time, and fault work so the simulation crates can drive
//! the same code with deterministic faults.

use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

/// Whether a directory sits on a local or a network filesystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsKind {
    /// A locally mounted filesystem.
    Local,
    /// A network or otherwise lock-hostile filesystem.
    Network,
}

/// Permission mode for a write. The concrete bits are OS specific.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileMode {
    /// Owner-only, `0600` on Unix.
    Private,
    /// Read-only, `0444` on Unix.
    ReadOnly,
}

impl FileMode {
    /// True when the mode makes the file read-only after write.
    pub fn is_readonly(self) -> bool {
        matches!(self, FileMode::ReadOnly)
    }
}

/// Metadata an operation needs from a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Meta {
    /// Byte length, zero for directories.
    pub len: u64,
    /// True for a directory.
    pub is_dir: bool,
    /// True when the file rejects writes.
    pub readonly: bool,
    /// Last modification time in Unix milliseconds when the platform exposes it.
    pub modified_ms: Option<u64>,
}

/// One directory entry name and whether it is a directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    /// Bare file name, never a path.
    pub name: String,
    /// True for a directory.
    pub is_dir: bool,
}

/// Shared or exclusive file lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockMode {
    /// Many readers.
    Shared,
    /// One writer.
    Exclusive,
}

impl LockMode {
    /// True for an exclusive lock.
    pub fn is_exclusive(self) -> bool {
        matches!(self, LockMode::Exclusive)
    }
}

/// An open lock file. Dropping the handle releases the lock.
pub trait LockHandle {
    /// Try to take the lock without waiting. Returns false when busy.
    fn try_acquire(&mut self, mode: LockMode) -> io::Result<bool>;
    /// Release a held lock.
    fn release(&mut self) -> io::Result<()>;
    /// Wait up to `slice` for a busy lock and take it. An implementation that
    /// can block in the kernel wakes as soon as the holder releases, so a
    /// holder that keeps reacquiring cannot starve the waiter between polls.
    /// The default sleeps for `slice` and tries once.
    fn acquire_within(&mut self, mode: LockMode, slice: std::time::Duration) -> io::Result<bool> {
        std::thread::sleep(slice);
        self.try_acquire(mode)
    }
}

/// A named crash or I/O fault returned by a failpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Simulated process death at this step. The operation stops.
    Crash,
    /// Return this I/O error to the operation.
    Io(io::ErrorKind),
}

/// The file seam. Production uses [`crate::RealFs`]; simulation uses `SimFs`.
/// Seams are shared across fetch worker threads, so every implementation is
/// `Send + Sync`.
pub trait Fs: Send + Sync {
    /// Read a whole file.
    fn read(&self, p: &Path) -> io::Result<Vec<u8>>;
    /// Open a file for streaming reads.
    fn open_read(&self, p: &Path) -> io::Result<Box<dyn Read>>;
    /// Read exactly `len` bytes at `offset` (a short file is an error). The
    /// default streams past `offset`; real files seek.
    fn read_range(&self, p: &Path, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        let mut reader = self.open_read(p)?;
        io::copy(&mut (&mut reader).take(offset), &mut io::sink())?;
        let mut out = vec![0; len];
        reader.read_exact(&mut out)?;
        Ok(out)
    }
    /// List a directory.
    fn read_dir(&self, p: &Path) -> io::Result<Vec<DirEntry>>;
    /// List a directory, rejecting non-UTF-8 filenames with `InvalidData`.
    fn read_dir_strict(&self, p: &Path) -> io::Result<Vec<DirEntry>> {
        self.read_dir(p)
    }
    /// Metadata for a path.
    fn metadata(&self, p: &Path) -> io::Result<Meta>;
    /// Symlink-safe nanosecond metadata. `Ok(None)` when `path` is missing.
    ///
    /// The default builds a stamp from [`Fs::metadata`] so external test seams
    /// keep compiling. `is_symlink` errors are treated as "not a symlink" only
    /// when the seam does not implement symlink checks (`Unsupported`).
    fn file_stat(&self, path: &Path) -> io::Result<Option<crate::FileStat>> {
        let meta = match self.metadata(path) {
            Ok(meta) => meta,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let is_symlink = match self.is_symlink(path) {
            Ok(value) => value,
            Err(error) if error.kind() == io::ErrorKind::Unsupported => false,
            Err(error) => return Err(error),
        };
        let mtime_ns = meta
            .modified_ms
            .map(|ms| i128::from(ms).saturating_mul(1_000_000))
            .unwrap_or(0);
        Ok(Some(crate::FileStat {
            dev: 0,
            ino: 0,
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
    /// True when `p` exists and is a symlink or Windows reparse point.
    /// Defaults fail-closed (`Unsupported`) so seams cannot silently bypass
    /// symlink checks.
    fn is_symlink(&self, _p: &Path) -> io::Result<bool> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this seam cannot check symlinks",
        ))
    }
    /// True when `p` exists and is a regular file (never a symlink, directory,
    /// FIFO, socket, or device node). Defaults fail-closed (`Unsupported`).
    fn is_regular_file(&self, _p: &Path) -> io::Result<bool> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this seam cannot check file kind",
        ))
    }
    /// Read the target path of a symbolic link. Defaults fail-closed
    /// (`Unsupported`) on seams without symlink support.
    fn read_link(&self, _p: &Path) -> io::Result<PathBuf> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "symlinks unsupported on this seam",
        ))
    }
    /// Create a symbolic link at `link` pointing to `target`. Defaults
    /// fail-closed (`Unsupported`) on seams without symlink support.
    fn create_symlink(&self, _target: &Path, _link: &Path) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "symlinks unsupported on this seam",
        ))
    }
    /// Create a directory link at `dst` pointing to `src` (symlink on Unix,
    /// symlink or junction on Windows). Defaults fail-closed (`Unsupported`)
    /// on seams without directory-link support.
    fn create_dir_link(&self, _src: &Path, _dst: &Path) -> io::Result<crate::DirLink> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "directory links unsupported on this seam",
        ))
    }
    /// Create a directory and all missing parents.
    fn create_dir_all(&self, p: &Path) -> io::Result<()>;
    /// Create a brand new file. Fails when the path exists.
    fn write_new(&self, p: &Path, bytes: &[u8], mode: FileMode) -> io::Result<()>;
    /// Create or truncate a file and return a streaming writer.
    fn create_writer(&self, p: &Path, mode: FileMode) -> io::Result<Box<dyn Write>>;
    /// Append bytes, creating the file when absent.
    fn append(&self, p: &Path, bytes: &[u8]) -> io::Result<()>;
    /// Cut an existing file to `len` bytes in place (same inode). The
    /// default refuses; the real and simulated seams implement it.
    fn truncate(&self, _p: &Path, _len: u64) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this seam cannot truncate",
        ))
    }
    /// Flush a file's data and metadata durably.
    fn sync_file(&self, p: &Path) -> io::Result<()>;
    /// Flush a directory entry change durably where the platform supports it.
    fn sync_dir(&self, p: &Path) -> io::Result<()>;
    /// Put a file before everything that follows: after a crash the drive holds a later
    /// change only if it also holds this file. The file is durable after the next
    /// [`Fs::sync_file`] or [`Fs::sync_dir`] on its device, so a caller that reports
    /// success ends with one of these. The default makes it durable at once.
    fn sync_file_ordered(&self, p: &Path) -> io::Result<()> {
        self.sync_file(p)
    }
    /// The first step for several files of one directory, which promises nothing yet:
    /// [`Fs::sync_dir_ordered`] of the directory then orders all of them. The default
    /// makes the file durable at once.
    fn sync_file_written(&self, p: &Path) -> io::Result<()> {
        self.sync_file(p)
    }
    /// As [`Fs::sync_file_ordered`], for the entries of a directory and its files that
    /// went through [`Fs::sync_file_written`].
    fn sync_dir_ordered(&self, p: &Path) -> io::Result<()> {
        self.sync_dir(p)
    }
    /// Start a directory fsync and return the rest of it as an owned closure
    /// a helper thread can run. The real seam opens the directory
    /// now and fsyncs the handle later; the default syncs now and returns a
    /// no-op.
    fn confirm_dir(&self, dir: &Path) -> io::Result<Box<dyn FnOnce() -> io::Result<()> + Send>> {
        self.sync_dir(dir)?;
        Ok(Box::new(|| Ok(())))
    }
    /// The write-ahead barrier this seam carries and the undecorated seam
    /// beneath it. `None` for every seam but [`crate::WalFs`].
    fn write_ahead(&self) -> Option<(&crate::WriteAhead, &dyn Fs)> {
        None
    }
    /// Rename, replacing the destination atomically.
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;
    /// Remove one file.
    fn remove_file(&self, p: &Path) -> io::Result<()>;
    /// Remove a directory tree, clearing read-only attributes without following
    /// symlinks or junctions.
    fn remove_dir_all(&self, _p: &Path) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this seam cannot remove directories",
        ))
    }
    /// Hard link `from` to `to`.
    fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()>;
    /// Toggle the read-only attribute.
    fn set_readonly(&self, p: &Path, on: bool) -> io::Result<()>;
    /// Classify the filesystem holding a path.
    fn fs_kind(&self, p: &Path) -> io::Result<FsKind>;
    /// Resolve every symlink in an existing path to its real target. The
    /// default returns the path unchanged; implementations that model symlinks
    /// override it so home resolution can canonicalize a linked parent.
    fn canonicalize(&self, p: &Path) -> io::Result<std::path::PathBuf> {
        Ok(p.to_path_buf())
    }
    /// Open a lock file. Acquiring is separate so a caller can bound the wait.
    fn open_lock(&self, p: &Path) -> io::Result<Box<dyn LockHandle>>;
    /// The Unix permission bits of an existing file, or `None` where the
    /// platform has no file modes. The default is `None`.
    fn file_mode(&self, _p: &Path) -> io::Result<Option<u32>> {
        Ok(None)
    }
    /// Set Unix permission bits on an existing file. A no-op where the
    /// platform has no file modes.
    fn set_file_mode(&self, _p: &Path, _bits: u32) -> io::Result<()> {
        Ok(())
    }
    /// Replace the file `dst` with one of `bytes` and the Unix mode `mode`, and create
    /// missing directories. No component of `dst` below `root` may be a link, or none
    /// at all without a `root`: the real seam checks that while it opens each
    /// directory, so the file never lands elsewhere when the tree changes meanwhile.
    fn write_below(
        &self,
        _root: Option<&Path>,
        dst: &Path,
        bytes: &[u8],
        mode: u32,
    ) -> io::Result<()> {
        let parent = dst.parent().ok_or(io::ErrorKind::InvalidInput)?;
        self.create_dir_all(parent)?;
        let temp = parent.join(format!(".{}.xqua-part", crate::random_16_hex()?));
        let written = self
            .write_new(&temp, bytes, FileMode::Private)
            .and_then(|()| self.sync_file_ordered(&temp))
            .and_then(|()| self.set_file_mode(&temp, mode))
            .and_then(|()| self.rename(&temp, dst));
        if let Err(error) = written {
            let _ = self.remove_file(&temp);
            return Err(error);
        }
        self.sync_dir(parent)
    }
    /// Remove the file or link `path`. No component between `root` and its name may be
    /// a link.
    fn remove_below(&self, _root: &Path, path: &Path) -> io::Result<()> {
        let _ = self.set_readonly(path, false);
        self.remove_file(path)
    }
    /// Probe host ReadPatch syscall tracing support.
    fn read_patch_probe(&self) -> crate::readpatch::ReadPatchProbe {
        crate::readpatch::ReadPatchProbe {
            backend: crate::readpatch::ReadPatchBackend::Unsupported,
            detail: "read-patch tracing probe is unsupported on this seam".to_string(),
        }
    }
}

/// Monotonic and wall clock seam.
pub trait Clock: Send + Sync {
    /// Monotonic nanoseconds since an arbitrary origin.
    fn mono_ns(&self) -> u64;
    /// Wall clock milliseconds since the Unix epoch.
    fn wall_ms(&self) -> u64;
}

/// Named failpoint seam.
pub trait Failpoints: Send + Sync {
    /// Return a fault when `point` is armed, otherwise `Ok(())`.
    fn check(&self, point: &str) -> std::result::Result<(), Fault>;
}

/// The injected bundle every production crate takes.
pub struct Host<'a> {
    /// File seam.
    pub fs: &'a dyn Fs,
    /// Clock seam.
    pub clock: &'a dyn Clock,
    /// Failpoint seam.
    pub fp: &'a dyn Failpoints,
}

impl<'a> Host<'a> {
    /// Bundle explicit seams.
    pub fn new(fs: &'a dyn Fs, clock: &'a dyn Clock, fp: &'a dyn Failpoints) -> Self {
        Self { fs, clock, fp }
    }

    /// Make every deferred journal frame durable before an effect
    /// the seam cannot see (a spawn, a trash move, a `std::fs` removal). A
    /// no-op for a host that does not defer.
    pub fn barrier(&self) -> crate::Result<()> {
        crate::wal::barrier(self.fs)
    }

    /// The witness a deferred append needs: `Some` only when this host's
    /// seam is a [`crate::WalFs`].
    pub fn deferred(&self) -> Option<crate::Deferred<'_>> {
        self.fs
            .write_ahead()
            .map(|(wal, raw)| crate::Deferred::new(wal, raw))
    }

    /// The undecorated file seam: the journal's own I/O never fires the
    /// barrier.
    pub fn raw_fs(&self) -> &dyn Fs {
        match self.fs.write_ahead() {
            Some((_, raw)) => raw,
            None => self.fs,
        }
    }
}

static REAL_FS: crate::RealFs = crate::RealFs;
static REAL_CLOCK: crate::RealClock = crate::RealClock;
static NO_FAILPOINTS: crate::NoFailpoints = crate::NoFailpoints;

impl Host<'static> {
    /// The real platform seams, no faults armed.
    pub fn real() -> Self {
        Self {
            fs: &REAL_FS,
            clock: &REAL_CLOCK,
            fp: &NO_FAILPOINTS,
        }
    }
}
