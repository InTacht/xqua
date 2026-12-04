//! Atomic file replacement: stage in a temp dir, fsync, set the mode, rename,
//! fsync the parent. Old or new, never partial.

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
    fs.write_new(&temp, bytes, FileMode::Private)?;
    fs.sync_file(&temp)?;
    if mode.is_readonly() {
        fs.set_readonly(&temp, true)?;
    }
    if let Err(first) = fs.rename(&temp, dst) {
        // Windows cannot rename over a read-only file; clear it and retry once.
        if fs.metadata(dst).is_ok() {
            let _ = fs.set_readonly(dst, false);
            let _ = fs.remove_file(dst);
            fs.rename(&temp, dst)?;
        } else {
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
    fs.write_new(&temp, bytes, FileMode::Private)?;
    fs.sync_file(&temp)?;
    fs.set_file_mode(&temp, bits)?;
    if let Err(first) = fs.rename(&temp, dst) {
        if fs.metadata(dst).is_ok() {
            let _ = fs.set_readonly(dst, false);
            let _ = fs.remove_file(dst);
            fs.rename(&temp, dst)?;
        } else {
            return Err(first);
        }
    }
    if let Some(parent) = dst.parent() {
        fs.sync_dir(parent)?;
    }
    Ok(())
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
    fs.write_new(&temp, bytes, FileMode::Private)?;
    if let Err(error) = fs.rename(&temp, dst) {
        let _ = fs.remove_file(&temp);
        return Err(error);
    }
    Ok(())
}
