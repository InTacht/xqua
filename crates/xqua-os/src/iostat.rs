//! Process-wide I/O counters. Every fsync
//! in a production crate goes through these helpers (or [`crate::RealFs`],
//! which calls them), so a receipt can report the count; `dirs_read` counts
//! only listings made through [`read_dir_counted`].

use std::{
    fs::File,
    io,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

static FSYNCS: AtomicU64 = AtomicU64::new(0);
static FLUSHES: AtomicU64 = AtomicU64::new(0);
static FLUSH_NS: AtomicU64 = AtomicU64::new(0);
static DIRS_READ: AtomicU64 = AtomicU64::new(0);

/// Counts since process start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoStats {
    /// File and directory fsyncs.
    pub fsyncs: u64,
    /// The fsyncs that waited until the drive had everything on its medium. Only on
    /// APFS there are others ([`sync_handle_ordered`]).
    pub flushes: u64,
    /// The time of `flushes`, summed over all threads.
    pub flush_ms: u64,
    /// Directory listings made through [`read_dir_counted`].
    pub dirs_read: u64,
}

/// The counters now.
pub fn io_stats() -> IoStats {
    IoStats {
        fsyncs: FSYNCS.load(Ordering::Relaxed),
        flushes: FLUSHES.load(Ordering::Relaxed),
        flush_ms: FLUSH_NS.load(Ordering::Relaxed) / 1_000_000,
        dirs_read: DIRS_READ.load(Ordering::Relaxed),
    }
}

/// Fsync an open file's data and metadata.
pub fn sync_handle(file: &File) -> io::Result<()> {
    FSYNCS.fetch_add(1, Ordering::Relaxed);
    FLUSHES.fetch_add(1, Ordering::Relaxed);
    let started = Instant::now();
    let synced = file.sync_all();
    let took = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    FLUSH_NS.fetch_add(took, Ordering::Relaxed);
    synced
}

/// Order an open file, or directory, before everything that is written after it, on
/// the medium of the drive, too. It is durable after the next [`sync_handle`] on the
/// same device. Only APFS can do this for less than a full sync.
pub fn sync_handle_ordered(file: &File) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    if crate::sys::on_apfs(file) {
        match crate::sys::barrier_fsync(file) {
            Ok(()) => {
                FSYNCS.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
            // The file system may drop what it could not write, and a second
            // sync would then report success.
            Err(error) if error.raw_os_error() == Some(libc::EIO) => return Err(error),
            // The flush below also covers what [`sync_handle_written`] wrote.
            Err(_) => {}
        }
    }
    sync_handle(file)
}

/// Bring an open file to the drive. [`sync_handle_ordered`] of its directory then
/// orders it together with the others there. Only APFS can do this for less than a
/// full sync.
pub fn sync_handle_written(file: &File) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    if crate::sys::on_apfs(file) {
        FSYNCS.fetch_add(1, Ordering::Relaxed);
        return crate::sys::plain_fsync(file);
    }
    sync_handle(file)
}

/// Fsync a directory so entry changes in it are durable. A no-op where the
/// platform has no directory fsync (the rename itself is durable there).
pub fn sync_dir_path(dir: &Path) -> io::Result<()> {
    sync_dir_with(dir, sync_handle)
}

/// As [`sync_dir_path`], with `sync` for the directory.
pub(crate) fn sync_dir_with(
    dir: &Path,
    sync: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<()> {
    #[cfg(unix)]
    {
        sync(&File::open(dir)?)
    }
    #[cfg(not(unix))]
    {
        let _ = (dir, sync);
        Ok(())
    }
}

/// `std::fs::read_dir`, counted in [`IoStats::dirs_read`].
pub fn read_dir_counted(dir: impl AsRef<Path>) -> io::Result<std::fs::ReadDir> {
    DIRS_READ.fetch_add(1, Ordering::Relaxed);
    std::fs::read_dir(dir)
}
