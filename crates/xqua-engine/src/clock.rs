//! Filesystem clocks. A sentinel is rewritten and its mtime read back, so
//! every time the engine compares against is the filesystem's own clock on
//! the same device, never the process clock (rulings R1 and R2).

use std::{io, path::Path};

/// One `stat` result with nanosecond times.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stat {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    pub(crate) size: u64,
    pub(crate) mtime_ns: i128,
    pub(crate) ctime_ns: i128,
    pub(crate) is_dir: bool,
    pub(crate) executable: bool,
}

/// `stat` without following a final symlink's absence: a missing path is
/// `Ok(None)`, and so is a path through a regular file (`ENOTDIR`, as for a
/// script's `../.git/HEAD` in a linked worktree whose `.git` is a file).
#[cfg(unix)]
pub(crate) fn stat(path: &Path) -> io::Result<Option<Stat>> {
    use std::os::unix::fs::MetadataExt;
    match std::fs::metadata(path) {
        Ok(meta) => Ok(Some(Stat {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            mtime_ns: i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()),
            ctime_ns: i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec()),
            is_dir: meta.is_dir(),
            executable: meta.mode() & 0o111 != 0,
        })),
        Err(error) if absent(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The path does not exist: not found, or a component is not a directory.
pub(crate) fn absent(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

#[cfg(not(unix))]
pub(crate) fn stat(_path: &Path) -> io::Result<Option<Stat>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "the native engine runs on Linux only",
    ))
}

/// A rewritten sentinel: its device and its fresh mtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sentinel {
    pub(crate) dev: u64,
    pub(crate) mtime_ns: i128,
}

/// Rewrite the sentinel at `path` and read its mtime back.
pub(crate) fn touch(path: &Path) -> io::Result<Sentinel> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut stamp = [0u8; 16];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    stamp.copy_from_slice(&now.to_le_bytes());
    std::fs::write(path, stamp)?;
    let meta = stat(path)?.ok_or_else(|| io::Error::other("sentinel vanished"))?;
    Ok(Sentinel {
        dev: meta.dev,
        mtime_ns: meta.mtime_ns,
    })
}

/// One second, the margin of both the compile-window rule and the stat-cache
/// racy rule.
pub(crate) const MARGIN_NS: i128 = 1_000_000_000;

/// The compile-window rule: an input whose mtime or ctime is at least
/// `t0 - 1 s`, or that lives on another device than the sentinel, may have
/// changed while the unit ran.
pub(crate) fn racy(stat: &Stat, t0: &Sentinel) -> bool {
    stat.dev != t0.dev
        || stat.mtime_ns >= t0.mtime_ns - MARGIN_NS
        || stat.ctime_ns >= t0.mtime_ns - MARGIN_NS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(mtime: i128, ctime: i128, dev: u64) -> Stat {
        Stat {
            dev,
            ino: 1,
            size: 1,
            mtime_ns: mtime,
            ctime_ns: ctime,
            is_dir: false,
            executable: false,
        }
    }

    #[test]
    fn test_compile_window_rule() {
        let t0 = Sentinel {
            dev: 7,
            mtime_ns: 10 * MARGIN_NS,
        };
        assert!(!racy(&at(8 * MARGIN_NS, 8 * MARGIN_NS, 7), &t0));
        // Same tick as t0 (probe G1-R1b) and inside the margin.
        assert!(racy(&at(10 * MARGIN_NS, 8 * MARGIN_NS, 7), &t0));
        assert!(racy(&at(9 * MARGIN_NS, 8 * MARGIN_NS, 7), &t0));
        // ctime alone (touch -d leaves ctime now).
        assert!(racy(&at(1, 10 * MARGIN_NS, 7), &t0));
        // Another device is never trusted.
        assert!(racy(&at(1, 1, 8), &t0));
    }
}
