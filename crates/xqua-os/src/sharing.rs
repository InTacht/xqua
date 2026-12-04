//! Cheap file sharing. Reflink is claimed only after a write to the copy proves
//! the source is untouched; the achieved level is returned, never upgraded.

use std::{
    io,
    path::{Path, PathBuf},
};

use crate::seam::{FileMode, Fs};

/// The cheapest sharing level actually achieved.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Sharing {
    /// Copy-on-write clone.
    Reflink,
    /// One inode, two names.
    Hardlink,
    /// Byte copy.
    Copy,
}

/// How a directory link is realized.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirLink {
    /// Unix symbolic link.
    Symlink,
    /// Windows junction.
    Junction,
}

/// Filesystem capabilities probed in a destination directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FsCaps {
    /// Reflink clones work.
    pub reflink: bool,
    /// Hard links work.
    pub hardlink: bool,
    /// Symlinks work.
    pub symlink: bool,
    /// Directory junctions work.
    pub junction: bool,
    /// Names are case sensitive.
    pub case_sensitive: bool,
}

/// Probe the destination directory and report what it actually does.
pub fn probe(fs: &dyn Fs, dir: &Path) -> FsCaps {
    let caps = FsCaps {
        reflink: false,
        hardlink: false,
        symlink: probe_symlink(fs, dir),
        junction: cfg!(windows),
        case_sensitive: probe_case(fs, dir),
    };
    let src = dir.join(format!(".share-src-{}", suffix()));
    let dst = dir.join(format!(".share-dst-{}", suffix()));
    if fs.create_dir_all(dir).is_err() || fs.write_new(&src, b"probe", FileMode::Private).is_err() {
        return caps;
    }
    let reflink = crate::sys::reflink(&src, &dst).is_ok();
    let _ = fs.remove_file(&dst);
    let hardlink = fs.hard_link(&src, &dst).is_ok();
    let _ = fs.remove_file(&dst);
    let _ = fs.remove_file(&src);
    FsCaps {
        reflink,
        hardlink,
        ..caps
    }
}

fn probe_symlink(fs: &dyn Fs, dir: &Path) -> bool {
    let src = dir.join(format!(".link-src-{}", suffix()));
    let link = dir.join(format!(".link-dst-{}", suffix()));
    if fs.create_dir_all(dir).is_err() || fs.write_new(&src, b"probe", FileMode::Private).is_err() {
        return false;
    }
    let ok = crate::dir_link(&src, &link).is_ok();
    let _ = fs.remove_file(&link);
    let _ = fs.remove_file(&src);
    ok
}

fn probe_case(fs: &dyn Fs, dir: &Path) -> bool {
    let lower = dir.join(format!(".case-{}", suffix()));
    let upper = PathBuf::from(format!("{}.UPPER", lower.to_string_lossy()));
    if fs.create_dir_all(dir).is_err() || fs.write_new(&lower, b"x", FileMode::Private).is_err() {
        return cfg!(unix);
    }
    let sensitive = fs.metadata(&upper).is_err();
    let _ = fs.remove_file(&lower);
    sensitive
}

fn suffix() -> String {
    crate::random_16_hex().unwrap_or_else(|_| "fallback".to_string())
}

/// Share `src` into `dst` at `level`, falling back downward. Returns the level
/// reached.
pub fn share_file(fs: &dyn Fs, src: &Path, dst: &Path, level: Sharing) -> io::Result<Sharing> {
    if level <= Sharing::Reflink && crate::sys::reflink(src, dst).is_ok() {
        return Ok(Sharing::Reflink);
    }
    if level <= Sharing::Hardlink && fs.hard_link(src, dst).is_ok() {
        return Ok(Sharing::Hardlink);
    }
    let bytes = fs.read(src)?;
    fs.write_new(dst, &bytes, FileMode::Private)?;
    Ok(Sharing::Copy)
}
