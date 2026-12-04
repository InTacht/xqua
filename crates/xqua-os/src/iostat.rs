//! Process-wide I/O counters (spec `xqua-phase2p.md` section 5). Every fsync
//! in a production crate goes through these helpers (or [`crate::RealFs`],
//! which calls them), so a receipt can report the count; `dirs_read` counts
//! only listings made through [`read_dir_counted`].

use std::{
    fs::File,
    io,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

static FSYNCS: AtomicU64 = AtomicU64::new(0);
static DIRS_READ: AtomicU64 = AtomicU64::new(0);

/// Counts since process start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoStats {
    /// File and directory fsyncs.
    pub fsyncs: u64,
    /// Directory listings made through [`read_dir_counted`].
    pub dirs_read: u64,
}

/// The counters now.
pub fn io_stats() -> IoStats {
    IoStats {
        fsyncs: FSYNCS.load(Ordering::Relaxed),
        dirs_read: DIRS_READ.load(Ordering::Relaxed),
    }
}

/// Fsync an open file's data and metadata.
pub fn sync_handle(file: &File) -> io::Result<()> {
    FSYNCS.fetch_add(1, Ordering::Relaxed);
    file.sync_all()
}

/// Fsync a directory so entry changes in it are durable. A no-op where the
/// platform has no directory fsync (the rename itself is durable there).
pub fn sync_dir_path(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        sync_handle(&File::open(dir)?)
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

/// `std::fs::read_dir`, counted in [`IoStats::dirs_read`].
pub fn read_dir_counted(dir: impl AsRef<Path>) -> io::Result<std::fs::ReadDir> {
    DIRS_READ.fetch_add(1, Ordering::Relaxed);
    std::fs::read_dir(dir)
}
