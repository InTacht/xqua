//! Cheap file sharing. Reflink is claimed only after a write to the copy proves
//! the source is untouched; the achieved level is returned, never upgraded.

use std::{io, path::Path};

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
    let tag = suffix();
    let lower = dir.join(format!(".case-{tag}"));
    let upper = dir.join(format!(".CASE-{tag}"));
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

/// Exclusive copy-on-write clone that never truncates existing files or follows
/// symlinks at `dst`.
pub fn reflink_new(src: &Path, dst: &Path) -> io::Result<()> {
    crate::sys::reflink_new(src, dst)
}

/// Return the hard-link count of `path` without following symlinks, or
/// `Ok(None)` when missing or unsupported.
pub fn nlink(path: &Path) -> io::Result<Option<u64>> {
    crate::sys::file_nlink(path)
}

/// Return `Ok(true)` only when `path` exists and has a hard-link count of `1`.
/// Returns `Ok(false)` when missing, multiply linked, or link count is unavailable
/// (failing closed so callers never mutate a possibly shared inode).
pub fn is_single_link(path: &Path) -> io::Result<bool> {
    Ok(matches!(nlink(path)?, Some(1)))
}

/// Copy `src` into a brand-new `dst` without truncating existing files or
/// following symlinks at `dst` (`O_CREAT | O_EXCL | O_NOFOLLOW` on Unix).
pub fn copy_file_exclusive(fs: &dyn Fs, src: &Path, dst: &Path) -> io::Result<()> {
    let mut reader = fs.open_read(src)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut writer = opts.open(dst)?;
    if let Err(err) = io::copy(&mut reader, &mut writer) {
        drop(writer);
        let _ = fs.remove_file(dst);
        return Err(err);
    }
    Ok(())
}

/// Share `src` into a brand-new `dst` (never truncating existing files or
/// following symlinks) with target permission `mode`.
///
/// Fallback order on reflink errors (`EXDEV`, `EOPNOTSUPP`, `ENOSYS`, or
/// `Unsupported`):
/// 1. Exclusive reflink (`reflink_new`), then apply `mode` on the new clone.
/// 2. Hardlink only when `allow_hardlink_readonly && mode == 0o444` (exact
///    `0o444`, never `0o555`), without calling `set_file_mode` or `set_readonly`
///    on the shared inode.
/// 3. Byte copy via `write_new`, then apply `mode` if needed.
pub fn share_file_with_mode(
    fs: &dyn Fs,
    src: &Path,
    dst: &Path,
    mode: u32,
    allow_hardlink_readonly: bool,
    level: Sharing,
) -> io::Result<Sharing> {
    if level <= Sharing::Reflink {
        match reflink_new(src, dst) {
            Ok(()) => {
                fs.set_file_mode(dst, mode)?;
                return Ok(Sharing::Reflink);
            }
            Err(err) if is_reflink_fallback_error(&err) => {}
            Err(err) => return Err(err),
        }
    }

    let can_hardlink = allow_hardlink_readonly && mode == 0o444;
    if level <= Sharing::Hardlink && can_hardlink {
        match fs.hard_link(src, dst) {
            Ok(()) => return Ok(Sharing::Hardlink),
            Err(err) if is_hardlink_fallback_error(&err) => {}
            Err(err) => return Err(err),
        }
    }

    let bytes = fs.read(src)?;
    let create_mode = if mode == 0o444 {
        FileMode::ReadOnly
    } else {
        FileMode::Private
    };
    fs.write_new(dst, &bytes, create_mode)?;
    if create_mode == FileMode::Private && mode != 0o600 {
        fs.set_file_mode(dst, mode)?;
    }
    Ok(Sharing::Copy)
}

fn is_reflink_fallback_error(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        err.kind() == io::ErrorKind::Unsupported
            || matches!(
                err.raw_os_error(),
                Some(libc::EXDEV | libc::EOPNOTSUPP | libc::ENOSYS)
            )
    }
    #[cfg(not(unix))]
    {
        err.kind() == io::ErrorKind::Unsupported
    }
}

fn is_hardlink_fallback_error(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        err.kind() == io::ErrorKind::Unsupported
            || matches!(
                err.raw_os_error(),
                Some(libc::EXDEV | libc::EOPNOTSUPP | libc::ENOSYS | libc::EMLINK)
            )
    }
    #[cfg(windows)]
    {
        // ERROR_NOT_SAME_DEVICE (17), ERROR_NOT_SUPPORTED (50).
        err.kind() == io::ErrorKind::Unsupported || matches!(err.raw_os_error(), Some(17 | 50))
    }
    #[cfg(all(not(unix), not(windows)))]
    {
        err.kind() == io::ErrorKind::Unsupported
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::*;
    #[cfg(unix)]
    use crate::RealFs;

    #[cfg(unix)]
    #[test]
    fn test_share_file_with_mode_hardlink_policy() {
        use std::os::unix::fs::PermissionsExt;

        let dir = xqua_test_support::scratch("share-mode-policy");
        let src = dir.join("blob");
        std::fs::write(&src, b"immutable-payload").expect("write src");
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o444)).expect("chmod src");

        let fs = RealFs;
        let dst_ro = dir.join("dst_ro");
        let achieved_ro = share_file_with_mode(&fs, &src, &dst_ro, 0o444, true, Sharing::Reflink)
            .expect("share 0o444");
        assert!(matches!(achieved_ro, Sharing::Reflink | Sharing::Hardlink));
        assert_eq!(
            std::fs::metadata(&dst_ro)
                .expect("meta ro")
                .permissions()
                .mode()
                & 0o777,
            0o444
        );

        let dst_rx = dir.join("dst_rx");
        let achieved_rx = share_file_with_mode(&fs, &src, &dst_rx, 0o555, true, Sharing::Reflink)
            .expect("share 0o555");
        assert_ne!(achieved_rx, Sharing::Hardlink);
        assert!(is_single_link(&dst_rx).expect("nlink dst_rx"));
        assert_eq!(
            std::fs::metadata(&dst_rx)
                .expect("meta rx")
                .permissions()
                .mode()
                & 0o777,
            0o555
        );
        assert_eq!(
            std::fs::metadata(&src)
                .expect("meta src")
                .permissions()
                .mode()
                & 0o777,
            0o444
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_reflink_new_rejects_existing_and_symlink() {
        let dir = xqua_test_support::scratch("reflink-new-excl");
        let src = dir.join("src");
        let existing = dir.join("existing");
        let link = dir.join("link");
        std::fs::write(&src, b"new").expect("write src");
        std::fs::write(&existing, b"old").expect("write existing");
        std::os::unix::fs::symlink(&existing, &link).expect("symlink");

        let err_existing = reflink_new(&src, &existing).expect_err("must reject existing");
        assert_eq!(err_existing.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&existing).expect("read existing"), b"old");

        let err_link = reflink_new(&src, &link).expect_err("must reject symlink");
        assert_eq!(err_link.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            std::fs::read(&existing).expect("existing untouched"),
            b"old"
        );
    }
}
