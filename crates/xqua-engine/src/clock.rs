//! Filesystem clocks. A sentinel is rewritten and its mtime read back, so
//! every time the engine compares against is the filesystem's own clock on
//! the same device, never the process clock.

use std::{ffi::OsStr, io, path::Path};

use xqua_build::FsClock;
use xqua_os::HeldDir;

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

/// `stat` following a final symlink when present: a missing path is
/// `Ok(None)`, and so is a path through a regular file (`ENOTDIR`, as for a
/// script's `../.git/HEAD` in a linked worktree whose `.git` is a file).
pub(crate) fn stat(path: &Path) -> io::Result<Option<Stat>> {
    let Some(mut st) = xqua_os::file_stat(path)? else {
        return Ok(None);
    };
    if st.is_symlink {
        match std::fs::canonicalize(path) {
            Ok(target) => match xqua_os::file_stat(&target)? {
                Some(target_st) => st = target_st,
                None => return Ok(None),
            },
            Err(error) if absent(&error) => return Ok(None),
            Err(error) => return Err(error),
        }
    }
    Ok(Some(Stat {
        dev: st.dev,
        ino: st.ino,
        size: st.size,
        mtime_ns: st.mtime_ns,
        ctime_ns: st.ctime_ns,
        is_dir: st.is_dir,
        executable: st.mode & 0o111 != 0,
    }))
}

/// The path does not exist: not found, or a component is not a directory.
pub(crate) fn absent(error: &io::Error) -> bool {
    let common = matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    );
    #[cfg(windows)]
    {
        common || matches!(error.raw_os_error(), Some(2 | 3 | 123 | 267))
    }
    #[cfg(not(windows))]
    {
        common
    }
}

/// A rewritten sentinel: its device and its fresh times.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sentinel {
    pub(crate) dev: u64,
    pub(crate) mtime_ns: i128,
    pub(crate) ctime_ns: i128,
}

impl From<Sentinel> for FsClock {
    fn from(sentinel: Sentinel) -> Self {
        FsClock {
            dev: sentinel.dev,
            ns: sentinel.mtime_ns.min(sentinel.ctime_ns),
        }
    }
}

/// Rewrite the sentinel at `path` and read its mtime back.
pub(crate) fn touch(path: &Path) -> io::Result<Sentinel> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    xqua_os::touch_mtime(path)?;
    let meta = stat(path)?.ok_or_else(|| io::Error::other("sentinel vanished"))?;
    Ok(Sentinel {
        dev: meta.dev,
        mtime_ns: meta.mtime_ns,
        ctime_ns: meta.ctime_ns,
    })
}

/// [`touch`] for the sentinel `name` in a directory that other processes may
/// change, such as the target directory.
pub(crate) fn touch_in(dir: &HeldDir, name: &str) -> io::Result<Sentinel> {
    dir.touch(OsStr::new(name)).map(|stat| Sentinel {
        dev: stat.dev,
        mtime_ns: stat.mtime_ns,
        ctime_ns: stat.ctime_ns,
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
            ctime_ns: 10 * MARGIN_NS,
        };
        assert!(!racy(&at(8 * MARGIN_NS, 8 * MARGIN_NS, 7), &t0));
        // Same tick as t0 and inside the margin.
        assert!(racy(&at(10 * MARGIN_NS, 8 * MARGIN_NS, 7), &t0));
        assert!(racy(&at(9 * MARGIN_NS, 8 * MARGIN_NS, 7), &t0));
        // ctime alone (touch -d leaves ctime now).
        assert!(racy(&at(1, 10 * MARGIN_NS, 7), &t0));
        // Another device is never trusted.
        assert!(racy(&at(1, 1, 8), &t0));
    }

    #[test]
    fn test_looks_use_the_smaller_time_of_the_clock_file() {
        for (mtime_ns, ctime_ns) in [(3, 5), (5, 3)] {
            let sentinel = Sentinel {
                dev: 7,
                mtime_ns,
                ctime_ns,
            };
            assert_eq!(FsClock::from(sentinel), FsClock { dev: 7, ns: 3 });
        }
    }
}
