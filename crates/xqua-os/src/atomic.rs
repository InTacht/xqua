//! Atomic file replacement: stage in a temp dir, order the bytes before what
//! follows, set the mode, rename, fsync the parent. Old or new, never partial.
//! The rename proves that all of it is on one device, so the last fsync makes the
//! bytes durable, too.

use std::{io, path::Path};

use crate::seam::{FileMode, Fs};

/// Replace `dst` with `bytes` atomically. The temp file lives in `tmp_dir` so
/// the rename stays on one filesystem.
pub fn atomic_write(
    fs: &dyn Fs,
    tmp_dir: &Path,
    dst: &Path,
    bytes: &[u8],
    mode: FileMode,
) -> io::Result<()> {
    fs.create_dir_all(tmp_dir)?;
    if let Some(parent) = dst.parent() {
        fs.create_dir_all(parent)?;
    }
    let temp = tmp_dir.join(format!("{}.part", crate::random_16_hex()?));
    let cleanup = |fs: &dyn Fs, path: &Path| {
        let _ = fs.set_readonly(path, false);
        let _ = fs.remove_file(path);
    };
    if let Err(err) = fs.write_new(&temp, bytes, FileMode::Private) {
        cleanup(fs, &temp);
        return Err(err);
    }
    if let Err(err) = fs.sync_file_ordered(&temp) {
        cleanup(fs, &temp);
        return Err(err);
    }
    if mode.is_readonly()
        && let Err(err) = fs.set_readonly(&temp, true)
    {
        cleanup(fs, &temp);
        return Err(err);
    }
    if let Err(first) = fs.rename(&temp, dst) {
        // Windows cannot rename over a read-only file; clear it and retry once.
        if fs.metadata(dst).is_ok() {
            let _ = fs.set_readonly(dst, false);
            let _ = fs.remove_file(dst);
            if let Err(second) = fs.rename(&temp, dst) {
                cleanup(fs, &temp);
                return Err(second);
            }
        } else {
            cleanup(fs, &temp);
            return Err(first);
        }
    }
    if let Some(parent) = dst.parent() {
        // Directory fsync is best-effort on platforms without it.
        fs.sync_dir(parent)?;
    }
    Ok(())
}

/// Replace `dst` atomically, preserving its existing Unix permission bits and
/// falling back to `default_mode` for a new file. Unlike [`atomic_write`], the
/// temp file is not forced read-only; the caller controls the final mode.
pub fn atomic_write_mode(
    fs: &dyn Fs,
    tmp_dir: &Path,
    dst: &Path,
    bytes: &[u8],
    default_mode: u32,
) -> io::Result<()> {
    fs.create_dir_all(tmp_dir)?;
    if let Some(parent) = dst.parent() {
        fs.create_dir_all(parent)?;
    }
    let bits = match fs.file_mode(dst) {
        Ok(Some(bits)) => bits,
        _ => default_mode,
    };
    let temp = tmp_dir.join(format!("{}.part", crate::random_16_hex()?));
    let cleanup = |fs: &dyn Fs, path: &Path| {
        let _ = fs.set_readonly(path, false);
        let _ = fs.remove_file(path);
    };
    if let Err(err) = fs.write_new(&temp, bytes, FileMode::Private) {
        cleanup(fs, &temp);
        return Err(err);
    }
    if let Err(err) = fs.sync_file_ordered(&temp) {
        cleanup(fs, &temp);
        return Err(err);
    }
    if let Err(err) = fs.set_file_mode(&temp, bits) {
        cleanup(fs, &temp);
        return Err(err);
    }
    if let Err(first) = fs.rename(&temp, dst) {
        if fs.metadata(dst).is_ok() {
            let _ = fs.set_readonly(dst, false);
            let _ = fs.remove_file(dst);
            if let Err(second) = fs.rename(&temp, dst) {
                cleanup(fs, &temp);
                return Err(second);
            }
        } else {
            cleanup(fs, &temp);
            return Err(first);
        }
    }
    if let Some(parent) = dst.parent() {
        fs.sync_dir(parent)?;
    }
    Ok(())
}

/// The permission bits of the existing file `dst`, else `default`.
pub fn mode_or(fs: &dyn Fs, dst: &Path, default: u32) -> u32 {
    fs.file_mode(dst).ok().flatten().unwrap_or(default)
}

/// Replace `dst` by temp plus rename with no file or directory fsync: old or
/// new after a crash, or a torn (possibly empty) file if the rename became
/// durable before the data. Only for files whose readers tolerate that: a
/// recency hint, or an index written after the fsync that covers its target.
pub fn replace_unsynced(fs: &dyn Fs, tmp_dir: &Path, dst: &Path, bytes: &[u8]) -> io::Result<()> {
    fs.create_dir_all(tmp_dir)?;
    if let Some(parent) = dst.parent() {
        fs.create_dir_all(parent)?;
    }
    let temp = tmp_dir.join(format!("{}.part", crate::random_16_hex()?));
    if let Err(error) = fs.write_new(&temp, bytes, FileMode::Private) {
        let _ = fs.remove_file(&temp);
        return Err(error);
    }
    if let Err(error) = fs.rename(&temp, dst) {
        let _ = fs.remove_file(&temp);
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;
    use crate::seam::{DirEntry, FsKind, LockHandle, Meta};

    struct FailRenameFs {
        inner: crate::RealFs,
    }

    impl Fs for FailRenameFs {
        fn read(&self, p: &Path) -> io::Result<Vec<u8>> {
            self.inner.read(p)
        }
        fn open_read(&self, p: &Path) -> io::Result<Box<dyn io::Read>> {
            self.inner.open_read(p)
        }
        fn read_dir(&self, p: &Path) -> io::Result<Vec<DirEntry>> {
            self.inner.read_dir(p)
        }
        fn metadata(&self, p: &Path) -> io::Result<Meta> {
            self.inner.metadata(p)
        }
        fn create_dir_all(&self, p: &Path) -> io::Result<()> {
            self.inner.create_dir_all(p)
        }
        fn write_new(&self, p: &Path, bytes: &[u8], mode: FileMode) -> io::Result<()> {
            self.inner.write_new(p, bytes, mode)
        }
        fn create_writer(&self, p: &Path, mode: FileMode) -> io::Result<Box<dyn io::Write>> {
            self.inner.create_writer(p, mode)
        }
        fn append(&self, p: &Path, bytes: &[u8]) -> io::Result<()> {
            self.inner.append(p, bytes)
        }
        fn sync_file(&self, p: &Path) -> io::Result<()> {
            self.inner.sync_file(p)
        }
        fn sync_dir(&self, p: &Path) -> io::Result<()> {
            self.inner.sync_dir(p)
        }
        fn rename(&self, _from: &Path, _to: &Path) -> io::Result<()> {
            Err(io::Error::other("injected rename failure"))
        }
        fn remove_file(&self, p: &Path) -> io::Result<()> {
            self.inner.remove_file(p)
        }
        fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()> {
            self.inner.hard_link(from, to)
        }
        fn set_readonly(&self, p: &Path, on: bool) -> io::Result<()> {
            self.inner.set_readonly(p, on)
        }
        fn fs_kind(&self, p: &Path) -> io::Result<FsKind> {
            self.inner.fs_kind(p)
        }
        fn open_lock(&self, p: &Path) -> io::Result<Box<dyn LockHandle>> {
            self.inner.open_lock(p)
        }
    }

    #[test]
    fn test_atomic_write_cleans_staging_on_rename_failure() {
        let dir = xqua_test_support::scratch("atomic-cleanup");
        let tmp = dir.join("tmp");
        let dst = dir.join("out.json");
        let fs = FailRenameFs {
            inner: crate::RealFs,
        };
        assert!(atomic_write(&fs, &tmp, &dst, b"hello", FileMode::ReadOnly).is_err());
        let leftover = std::fs::read_dir(&tmp).expect("read tmp").count();
        assert_eq!(
            leftover, 0,
            "staging .part file must be unlinked on failure"
        );
    }
}
