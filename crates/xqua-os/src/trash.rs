//! Move a path into a trash directory so a mistake is recoverable for a while.

use std::path::{Path, PathBuf};

use crate::{
    Error, Result,
    seam::{FileMode, Fs},
};

/// Move `path` under `trash_dir` with a unique name. Falls back to copy and
/// remove when the two paths are on different filesystems.
pub fn trash(fs: &dyn Fs, path: &Path, trash_dir: &Path) -> Result<PathBuf> {
    // Rule W1: a trash move is an effect.
    crate::wal::barrier(fs)?;
    fs.create_dir_all(trash_dir)
        .map_err(|e| Error::from_io("trash.dir", e))?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "entry".to_string());
    let stamp = crate::random_16_hex().map_err(|e| Error::from_io("trash.name", e))?;
    let dst = trash_dir.join(format!("{name}.{stamp}"));
    if fs.rename(path, &dst).is_ok() {
        return Ok(dst);
    }
    let meta = fs
        .metadata(path)
        .map_err(|e| Error::from_io("trash.metadata", e))?;
    if meta.is_dir {
        copy_tree(fs, path, &dst)?;
    } else {
        let bytes = fs.read(path).map_err(|e| Error::from_io("trash.read", e))?;
        fs.write_new(&dst, &bytes, FileMode::Private)
            .map_err(|e| Error::from_io("trash.write", e))?;
    }
    fs.remove_file(path)
        .map_err(|e| Error::from_io("trash.remove", e))?;
    Ok(dst)
}

fn copy_tree(fs: &dyn Fs, src: &Path, dst: &Path) -> Result<()> {
    fs.create_dir_all(dst)
        .map_err(|e| Error::from_io("trash.copy_dir", e))?;
    for entry in fs
        .read_dir(src)
        .map_err(|e| Error::from_io("trash.read_dir", e))?
    {
        let from = src.join(&entry.name);
        let to = dst.join(&entry.name);
        if entry.is_dir {
            copy_tree(fs, &from, &to)?;
        } else {
            let bytes = fs
                .read(&from)
                .map_err(|e| Error::from_io("trash.read", e))?;
            fs.write_new(&to, &bytes, FileMode::Private)
                .map_err(|e| Error::from_io("trash.write", e))?;
        }
    }
    Ok(())
}
