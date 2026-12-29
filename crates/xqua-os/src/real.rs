//! Real platform seams: standard-library files, the system clocks, no faults.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use crate::seam::{
    Clock, DirEntry, Failpoints, Fault, FileMode, Fs, FsKind, LockHandle, LockMode, Meta,
};

/// The standard-library file seam.
#[derive(Clone, Copy, Debug, Default)]
pub struct RealFs;

impl RealFs {
    fn open_options(mode: FileMode) -> OpenOptions {
        let _ = mode;
        OpenOptions::new()
    }
}

impl Fs for RealFs {
    fn read(&self, p: &Path) -> io::Result<Vec<u8>> {
        fs::read(p)
    }

    fn open_read(&self, p: &Path) -> io::Result<Box<dyn Read>> {
        Ok(Box::new(File::open(p)?))
    }

    fn read_range(&self, p: &Path, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        use std::io::{Seek, SeekFrom};
        let mut file = File::open(p)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut out = vec![0; len];
        file.read_exact(&mut out)?;
        Ok(out)
    }

    fn read_dir(&self, p: &Path) -> io::Result<Vec<DirEntry>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(p)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let is_dir = entry.file_type()?.is_dir();
            out.push(DirEntry { name, is_dir });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn read_dir_strict(&self, p: &Path) -> io::Result<Vec<DirEntry>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(p)? {
            let entry = entry?;
            let name = entry.file_name().into_string().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "directory contains a non-UTF-8 filename",
                )
            })?;
            let is_dir = entry.file_type()?.is_dir();
            out.push(DirEntry { name, is_dir });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn metadata(&self, p: &Path) -> io::Result<Meta> {
        let meta = fs::symlink_metadata(p)?;
        let modified_ms = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64);
        Ok(Meta {
            len: if meta.is_dir() { 0 } else { meta.len() },
            is_dir: meta.is_dir(),
            readonly: meta.permissions().readonly(),
            modified_ms,
        })
    }

    fn file_stat(&self, path: &Path) -> io::Result<Option<crate::FileStat>> {
        let stripped = strip_trailing_path_sep(path);
        crate::file_stat(stripped.as_deref().unwrap_or(path))
    }

    fn is_symlink(&self, p: &Path) -> io::Result<bool> {
        crate::file_stat(p).map(|opt| opt.is_some_and(|s| s.is_symlink))
    }

    fn is_regular_file(&self, p: &Path) -> io::Result<bool> {
        if self.is_symlink(p)? {
            return Ok(false);
        }
        match fs::symlink_metadata(p) {
            Ok(meta) => Ok(meta.file_type().is_file()),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    #[cfg(unix)]
    fn read_link(&self, p: &Path) -> io::Result<PathBuf> {
        fs::read_link(p)
    }

    #[cfg(windows)]
    fn read_link(&self, p: &Path) -> io::Result<PathBuf> {
        fs::read_link(p)
    }

    #[cfg(all(not(unix), not(windows)))]
    fn read_link(&self, _p: &Path) -> io::Result<PathBuf> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "symlinks unsupported on this platform",
        ))
    }

    #[cfg(unix)]
    fn create_symlink(&self, target: &Path, link: &Path) -> io::Result<()> {
        std::os::unix::fs::symlink(target, link)
    }

    #[cfg(windows)]
    fn create_symlink(&self, target: &Path, link: &Path) -> io::Result<()> {
        std::os::windows::fs::symlink_file(target, link)
    }

    #[cfg(all(not(unix), not(windows)))]
    fn create_symlink(&self, _target: &Path, _link: &Path) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "symlinks unsupported on this platform",
        ))
    }

    fn create_dir_link(&self, src: &Path, dst: &Path) -> io::Result<crate::DirLink> {
        crate::dir_link(src, dst)
    }

    fn create_dir_all(&self, p: &Path) -> io::Result<()> {
        create_dir_all_private(p)
    }

    fn write_new(&self, p: &Path, bytes: &[u8], mode: FileMode) -> io::Result<()> {
        let mut options = Self::open_options(mode);
        options.write(true).create_new(true);
        set_create_mode(&mut options, mode);
        let mut file = options.open(p)?;
        file.write_all(bytes)?;
        Ok(())
    }

    fn create_writer(&self, p: &Path, mode: FileMode) -> io::Result<Box<dyn Write>> {
        let mut options = Self::open_options(mode);
        options.write(true).create(true).truncate(true);
        set_create_mode(&mut options, mode);
        Ok(Box::new(options.open(p)?))
    }

    fn append(&self, p: &Path, bytes: &[u8]) -> io::Result<()> {
        let mut options = Self::open_options(FileMode::Private);
        options.write(true).append(true).create(true);
        set_create_mode(&mut options, FileMode::Private);
        let mut file = options.open(p)?;
        file.write_all(bytes)
    }

    fn truncate(&self, p: &Path, len: u64) -> io::Result<()> {
        OpenOptions::new().write(true).open(p)?.set_len(len)
    }

    fn sync_file(&self, p: &Path) -> io::Result<()> {
        sync_file_path(p)
    }

    fn sync_file_ordered(&self, p: &Path) -> io::Result<()> {
        crate::sync_handle_ordered(&open_to_sync(p)?)
    }

    fn sync_file_written(&self, p: &Path) -> io::Result<()> {
        crate::sync_handle_written(&open_to_sync(p)?)
    }

    fn sync_dir_ordered(&self, p: &Path) -> io::Result<()> {
        crate::iostat::sync_dir_with(p, crate::sync_handle_ordered)
    }

    #[cfg(unix)]
    fn confirm_dir(&self, dir: &Path) -> io::Result<Box<dyn FnOnce() -> io::Result<()> + Send>> {
        let handle = File::open(dir)?;
        Ok(Box::new(move || crate::sync_handle(&handle)))
    }

    fn sync_dir(&self, p: &Path) -> io::Result<()> {
        crate::sync_dir_path(p)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        replace_file(from, to)
    }

    fn remove_file(&self, p: &Path) -> io::Result<()> {
        fs::remove_file(p)
    }

    fn remove_dir_all(&self, p: &Path) -> io::Result<()> {
        // std goes down by descriptor, so no path is too long for it. Only modes
        // stop it.
        fs::remove_dir_all(p).or_else(|_| {
            clear_readonly_top_down(p);
            fs::remove_dir_all(p)
        })
    }

    fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::hard_link(from, to)
    }

    fn set_readonly(&self, p: &Path, on: bool) -> io::Result<()> {
        set_readonly_platform(p, on)
    }

    fn fs_kind(&self, p: &Path) -> io::Result<FsKind> {
        crate::fskind::fs_kind_real(p)
    }

    fn canonicalize(&self, p: &Path) -> io::Result<std::path::PathBuf> {
        let canon = fs::canonicalize(p)?;
        #[cfg(windows)]
        let canon = simplify_windows_verbatim(canon);
        Ok(canon)
    }

    fn open_lock(&self, p: &Path) -> io::Result<Box<dyn LockHandle>> {
        if let Some(parent) = p.parent() {
            create_dir_all_private(parent)?;
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(crate::sys::LOCK_OPEN_FLAGS);
        }
        let file = options.open(p)?;
        Ok(Box::new(RealLock {
            file,
            held: false,
            held_exclusive: false,
            #[cfg(unix)]
            waiter: None,
            #[cfg(windows)]
            win: crate::sys::WinLockState::new(),
        }))
    }

    #[cfg(unix)]
    fn file_mode(&self, p: &Path) -> io::Result<Option<u32>> {
        use std::os::unix::fs::PermissionsExt;
        Ok(Some(fs::metadata(p)?.permissions().mode() & 0o777))
    }

    #[cfg(unix)]
    fn set_file_mode(&self, p: &Path, bits: u32) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(p, fs::Permissions::from_mode(bits))
    }

    fn write_below(
        &self,
        root: Option<&Path>,
        dst: &Path,
        bytes: &[u8],
        mode: u32,
    ) -> io::Result<()> {
        let (Some(parent), Some(name)) = (dst.parent(), dst.file_name()) else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let dir = match root {
            Some(root) => crate::HeldDir::create_below(root, parent)?,
            None => crate::HeldDir::create(parent)?,
        };
        dir.write(name, bytes, mode)
    }

    fn remove_below(&self, root: &Path, path: &Path) -> io::Result<()> {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let dir = crate::HeldDir::open_below(root, parent)?;
        #[cfg(windows)]
        let _ = set_readonly_platform(path, false);
        dir.remove_file(name)
    }

    fn read_patch_probe(&self) -> crate::readpatch::ReadPatchProbe {
        crate::probe_read_patch()
    }
}

struct RealLock {
    file: File,
    held: bool,
    held_exclusive: bool,
    /// A blocked kernel wait on a duplicate of `file` (same open file
    /// description, so the lock it takes is this handle's). Abandoned with the
    /// handle, it releases on its own when granted: dropping the duplicate
    /// closes the last descriptor of the description.
    #[cfg(unix)]
    waiter: Option<std::sync::mpsc::Receiver<io::Result<()>>>,
    #[cfg(windows)]
    win: crate::sys::WinLockState,
}

impl LockHandle for RealLock {
    fn try_acquire(&mut self, mode: LockMode) -> io::Result<bool> {
        let exclusive = mode.is_exclusive();
        #[cfg(windows)]
        {
            if self.held {
                if self.held_exclusive == exclusive {
                    return Ok(true);
                }
                self.release()?;
            }
            let acquired = self.win.try_acquire(&self.file, exclusive)?;
            if acquired {
                self.held = true;
                self.held_exclusive = exclusive;
            }
            Ok(acquired)
        }
        #[cfg(unix)]
        {
            if self.held && self.held_exclusive == exclusive {
                return Ok(true);
            }
            let acquired = crate::sys::try_flock(&self.file, exclusive)?;
            if acquired {
                self.held = true;
                self.held_exclusive = exclusive;
            }
            Ok(acquired)
        }
    }

    fn release(&mut self) -> io::Result<()> {
        #[cfg(windows)]
        if self.win.cancel_pending(&self.file) {
            self.held = true;
        }
        if self.held {
            crate::sys::unlock(&self.file)?;
            self.held = false;
            self.held_exclusive = false;
        }
        Ok(())
    }

    #[cfg(unix)]
    fn acquire_within(&mut self, mode: LockMode, slice: std::time::Duration) -> io::Result<bool> {
        use std::sync::mpsc::{RecvTimeoutError, channel};
        let exclusive = mode.is_exclusive();
        if self.held && self.held_exclusive == exclusive {
            return Ok(true);
        }
        if self.waiter.is_none() {
            let dup = self.file.try_clone()?;
            let (tx, rx) = channel();
            std::thread::Builder::new()
                .name("xqua-lock-wait".to_string())
                .spawn(move || {
                    let _ = tx.send(crate::sys::flock_blocking(&dup, exclusive));
                })?;
            self.waiter = Some(rx);
        }
        let waited = match &self.waiter {
            Some(rx) => rx.recv_timeout(slice),
            None => return Ok(false),
        };
        match waited {
            Ok(result) => {
                self.waiter = None;
                result?;
                self.held = true;
                self.held_exclusive = exclusive;
                Ok(true)
            }
            Err(RecvTimeoutError::Timeout) => Ok(false),
            Err(RecvTimeoutError::Disconnected) => {
                self.waiter = None;
                Err(io::Error::other("lock wait thread ended"))
            }
        }
    }

    #[cfg(windows)]
    fn acquire_within(&mut self, mode: LockMode, slice: std::time::Duration) -> io::Result<bool> {
        let exclusive = mode.is_exclusive();
        if self.held {
            if self.held_exclusive == exclusive {
                return Ok(true);
            }
            self.release()?;
        }
        let acquired = self.win.acquire_within(&self.file, exclusive, slice)?;
        if acquired {
            self.held = true;
            self.held_exclusive = exclusive;
        }
        Ok(acquired)
    }
}

impl Drop for RealLock {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

/// Strip a trailing `/` or `\` so Win32 `GetFileAttributes` does not return
/// `ERROR_INVALID_NAME` (123) for untracked nested paths such as `sub/`.
/// A root path (`/`, `\`, or `C:\`) is left unchanged: on Windows `C:` means the
/// current directory of that drive.
fn strip_trailing_path_sep(path: &Path) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
        let bytes = path.as_os_str().as_bytes();
        if bytes.len() <= 1 || (bytes[bytes.len() - 1] != b'/' && bytes[bytes.len() - 1] != b'\\') {
            return None;
        }
        let mut end = bytes.len();
        while end > 1 && (bytes[end - 1] == b'/' || bytes[end - 1] == b'\\') {
            end -= 1;
        }
        Some(PathBuf::from(OsStr::from_bytes(&bytes[..end])))
    }
    #[cfg(not(unix))]
    {
        let text = path.to_string_lossy();
        if text.len() <= 1 || !(text.ends_with('/') || text.ends_with('\\')) {
            return None;
        }
        let trimmed = text.trim_end_matches(['/', '\\']);
        if trimmed.is_empty() || trimmed.ends_with(':') {
            return None;
        }
        Some(PathBuf::from(trimmed))
    }
}

#[cfg(unix)]
fn create_dir_all_private(p: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().recursive(true).mode(0o700).create(p)
}

#[cfg(not(unix))]
fn create_dir_all_private(p: &Path) -> io::Result<()> {
    fs::create_dir_all(p)
}

#[cfg(unix)]
fn set_create_mode(options: &mut OpenOptions, mode: FileMode) {
    use std::os::unix::fs::OpenOptionsExt;
    let bits = if mode.is_readonly() { 0o444 } else { 0o600 };
    options.mode(bits);
}

#[cfg(not(unix))]
fn set_create_mode(_options: &mut OpenOptions, _mode: FileMode) {}

#[cfg(unix)]
fn set_readonly_platform(p: &Path, on: bool) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let bits = if on { 0o444 } else { 0o644 };
    fs::set_permissions(p, fs::Permissions::from_mode(bits))
}

#[cfg(not(unix))]
fn set_readonly_platform(p: &Path, on: bool) -> io::Result<()> {
    let mut perms = fs::metadata(p)?.permissions();
    perms.set_readonly(on);
    fs::set_permissions(p, perms)
}

/// Prepare the tree at `p` for its removal, as far as possible: the removal
/// reports what is still in its way.
fn clear_readonly_top_down(p: &Path) {
    let (Ok(meta), Ok(stat)) = (fs::symlink_metadata(p), crate::file_stat(p)) else {
        return;
    };
    if meta.file_type().is_symlink() || stat.is_some_and(|s| s.is_symlink) {
        return;
    }
    let _ = clear_readonly_entry(p, &meta);
    if meta.file_type().is_dir()
        && let Ok(entries) = fs::read_dir(p)
    {
        for entry in entries.flatten() {
            clear_readonly_top_down(&entry.path());
        }
    }
}

/// The owner needs all access to a directory to empty it. The mode of a file
/// does not matter for its removal, and changing it would also change the file
/// that a hard link shares with another directory.
#[cfg(unix)]
fn clear_readonly_entry(p: &Path, meta: &fs::Metadata) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode();
    if !meta.is_dir() || mode & 0o700 == 0o700 {
        return Ok(());
    }
    fs::set_permissions(p, fs::Permissions::from_mode(mode | 0o700))
}

#[cfg(not(unix))]
fn clear_readonly_entry(p: &Path, meta: &fs::Metadata) -> io::Result<()> {
    let mut perms = meta.permissions();
    if !perms.readonly() {
        return Ok(());
    }
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    fs::set_permissions(p, perms)
}

/// Real monotonic and wall clocks.
#[derive(Clone, Copy, Debug, Default)]
pub struct RealClock;

impl Clock for RealClock {
    fn mono_ns(&self) -> u64 {
        use std::sync::OnceLock;
        static ORIGIN: OnceLock<Instant> = OnceLock::new();
        ORIGIN.get_or_init(Instant::now).elapsed().as_nanos() as u64
    }

    fn wall_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

/// A failpoint seam that never fires.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoFailpoints;

impl Failpoints for NoFailpoints {
    fn check(&self, _point: &str) -> std::result::Result<(), Fault> {
        Ok(())
    }
}

/// Open `path` and flush its data and metadata durably.
///
/// On Windows `FlushFileBuffers` requires write access, so the file is opened
/// writable there; callers must sync before marking a file read-only.
pub fn sync_file_path(path: &Path) -> io::Result<()> {
    crate::sync_handle(&open_to_sync(path)?)
}

fn open_to_sync(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    return OpenOptions::new().write(true).open(path);
    #[cfg(not(windows))]
    File::open(path)
}

/// Rewrite `path` with a non-empty timestamp payload so the filesystem updates
/// `mtime` reliably across platforms. On Windows NTFS, overwriting an existing
/// zero-byte file with zero bytes leaves `LastWriteTime` unchanged.
pub fn touch_mtime(path: &Path) -> io::Result<()> {
    let mut stamp = [0u8; 16];
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    stamp.copy_from_slice(&now.to_le_bytes());
    fs::write(path, stamp)
}

#[cfg(windows)]
fn try_rename_aside_replace(from: &Path, to: &Path) -> Option<io::Result<()>> {
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    let meta = fs::symlink_metadata(to).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let parent = to.parent()?;
    let name = to
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_default();
    let pid = std::process::id();
    let mut bak = None;
    for _ in 0..8 {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let cand = parent.join(format!(".{name}.xqua-old-{pid}-{seq}.tmp"));
        if fs::symlink_metadata(&cand).is_err() {
            bak = Some(cand);
            break;
        }
    }
    let bak = bak?;
    // A sharing violation here is retryable. Returning `None` made the caller
    // treat the destination as "not a regular file" and stop trying to move
    // it aside, so a Defender lock on `to` failed the replace immediately.
    if let Err(err) = fs::rename(to, &bak) {
        if is_win_access_or_sharing(&err) {
            return Some(Err(err));
        }
        return None;
    }
    match fs::rename(from, to) {
        Ok(()) => {
            // DeleteFile refuses a read-only backup. Clear only `bak`:
            // `to` is the published file and must keep the bit it arrived with.
            clear_readonly_file(&bak);
            let _ = fs::remove_file(&bak);
            Some(Ok(()))
        }
        Err(err) => {
            let _ = fs::rename(&bak, to);
            Some(Err(err))
        }
    }
}

/// Sleeps between Windows replace attempts. Sum is 1.57s, inside the
/// 1.5s to 2s budget for a Defender lock on a freshly written PE.
#[cfg(windows)]
const WINDOWS_REPLACE_BACKOFF_MS: [u64; 6] = [20, 50, 100, 200, 400, 800];

#[cfg(windows)]
fn is_win_access_or_sharing(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied || matches!(err.raw_os_error(), Some(5 | 32))
}

#[cfg(windows)]
fn is_readonly_file(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => !meta.file_type().is_symlink() && meta.permissions().readonly(),
        Err(_) => false,
    }
}

#[cfg(windows)]
fn clear_readonly_file(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.permissions().readonly() {
        return false;
    }
    let mut perms = meta.permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    fs::set_permissions(path, perms).is_ok()
}

#[cfg(windows)]
fn restore_readonly_file(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        let mut perms = meta.permissions();
        perms.set_readonly(true);
        let _ = fs::set_permissions(path, perms);
    }
}

/// Rename `from` onto `to`, replacing an existing destination.
///
/// On Windows, replacing a read-only file in place fails with
/// `PermissionDenied` (`ERROR_ACCESS_DENIED`). `MoveFileW` can still rename a
/// read-only file to a free name, so an existing destination is moved aside
/// and only the backup is made writable, to delete it. A read-only source
/// (CAS objects are marked read-only before publish) never clears `to`: a
/// failed race must leave an already-published blob read-only. If that source
/// has to be cleared so `MoveFileW` will move it, the published path is marked
/// read-only again before `Ok`. Writable sources clear `to` only when an
/// in-place replace still needs it, and a returned `Err` restores that bit
/// when it was set. Sharing violations
/// (`ERROR_ACCESS_DENIED` 5 and `ERROR_SHARING_VIOLATION` 32) retry across
/// `WINDOWS_REPLACE_BACKOFF_MS`.
pub fn replace_file(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        // CAS marks the temp read-only before publish. Try the move before
        // clearing that bit: MoveFileW can rename a read-only file, and
        // clearing it would publish a mutable blob.
        let from_readonly = is_readonly_file(from);
        match fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(err) if !is_win_access_or_sharing(&err) => return Err(err),
            Err(_) => {}
        }
        let was_readonly = is_readonly_file(to);
        let mut cleared_to = false;
        let mut cleared_from = false;
        let mut delays = WINDOWS_REPLACE_BACKOFF_MS.iter().copied();
        let last_err = loop {
            let mut err = match fs::rename(from, to) {
                Ok(()) => {
                    if cleared_from {
                        restore_readonly_file(to);
                    }
                    return Ok(());
                }
                Err(err) if !is_win_access_or_sharing(&err) => {
                    if cleared_to && was_readonly {
                        restore_readonly_file(to);
                    }
                    if cleared_from {
                        restore_readonly_file(from);
                    }
                    return Err(err);
                }
                Err(err) => err,
            };
            if let Some(aside_res) = try_rename_aside_replace(from, to) {
                match aside_res {
                    Ok(()) => {
                        if cleared_from {
                            restore_readonly_file(to);
                        }
                        return Ok(());
                    }
                    Err(aside_err) if !is_win_access_or_sharing(&aside_err) => {
                        if cleared_to && was_readonly {
                            restore_readonly_file(to);
                        }
                        if cleared_from {
                            restore_readonly_file(from);
                        }
                        return Err(aside_err);
                    }
                    Err(aside_err) => err = aside_err,
                }
            }
            // In-place replace of a writable source cannot land on a read-only
            // destination. A read-only source must not strip `to`: a lost race
            // has to leave the already-published blob immutable.
            if !from_readonly && was_readonly && !cleared_to {
                cleared_to = clear_readonly_file(to);
                if cleared_to {
                    match fs::rename(from, to) {
                        Ok(()) => return Ok(()),
                        Err(retry) if !is_win_access_or_sharing(&retry) => {
                            restore_readonly_file(to);
                            return Err(retry);
                        }
                        Err(retry) => err = retry,
                    }
                }
            } else if from_readonly && !cleared_from {
                // Some Windows denies MoveFile on a read-only source (os error
                // 5). Clear only `from`, then put the bit back on `to` after
                // a successful publish. Never clear the existing blob.
                cleared_from = clear_readonly_file(from);
                if cleared_from {
                    continue;
                }
            }
            match delays.next() {
                Some(ms) => std::thread::sleep(std::time::Duration::from_millis(ms)),
                None => break err,
            }
        };
        if cleared_to && was_readonly {
            restore_readonly_file(to);
        }
        if cleared_from {
            restore_readonly_file(from);
        }
        Err(last_err)
    }
    #[cfg(not(windows))]
    {
        fs::rename(from, to)
    }
}

/// Rename `from` onto `to` without stripping read-only attributes from either
/// path. On Windows, `ERROR_ACCESS_DENIED` (5) fails immediately so hardlinked
/// CAS blobs are never made mutable; only `ERROR_SHARING_VIOLATION` (32)
/// retries across `WINDOWS_REPLACE_BACKOFF_MS`. On Unix, this performs an
/// atomic `rename(2)`.
pub fn replace_file_no_unprotect(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        let mut delays = WINDOWS_REPLACE_BACKOFF_MS.iter().copied();
        loop {
            match fs::rename(from, to) {
                Ok(()) => return Ok(()),
                Err(err) if err.raw_os_error() == Some(32) => match delays.next() {
                    Some(ms) => std::thread::sleep(std::time::Duration::from_millis(ms)),
                    None => return Err(err),
                },
                Err(err) => return Err(err),
            }
        }
    }
    #[cfg(not(windows))]
    {
        fs::rename(from, to)
    }
}

fn is_windows_reserved_name(component: &str) -> bool {
    let stem = component.split('.').next().unwrap_or(component);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Strip a Windows `\\?\` verbatim prefix when the simplified drive or UNC
/// path fits within `MAX_PATH` (`<= 259` UTF-16 code units) and has no
/// components that Win32 path normalization would alter (trailing `.` or
/// space, `.`/`..`, or reserved device names).
pub fn simplify_windows_verbatim(path: std::path::PathBuf) -> std::path::PathBuf {
    let Some(text) = path.to_str() else {
        return path;
    };
    let (candidate, components_tail) = if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        if rest.is_empty() || rest.starts_with('\\') {
            return path;
        }
        (format!(r"\\{rest}"), rest)
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if !(bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\')
        {
            return path;
        }
        (rest.to_string(), &rest[3..])
    } else {
        return path;
    };
    if candidate.encode_utf16().count() > 259 {
        return path;
    }
    for segment in components_tail.split('\\') {
        if segment.is_empty() {
            continue;
        }
        if segment == "."
            || segment == ".."
            || segment.ends_with('.')
            || segment.ends_with(' ')
            || is_windows_reserved_name(segment)
        {
            return path;
        }
    }
    std::path::PathBuf::from(candidate)
}

#[cfg(test)]
mod dir_link_tests {
    use super::*;

    #[test]
    fn test_real_fs_create_dir_link() {
        let dir = xqua_test_support::scratch("real-dir-link");
        let src = dir.join("src");
        let dst = dir.join("dst");
        fs::create_dir_all(&src).expect("mkdir src");
        fs::write(src.join("hello.txt"), b"ok").expect("write");

        let real = RealFs;
        let kind = real.create_dir_link(&src, &dst).expect("create_dir_link");
        if cfg!(windows) {
            assert_eq!(kind, crate::DirLink::Junction);
        } else {
            assert_eq!(kind, crate::DirLink::Symlink);
        }
        assert_eq!(
            fs::read(dst.join("hello.txt")).expect("read through link"),
            b"ok"
        );
        let err = real
            .create_dir_link(&src, &dst)
            .expect_err("duplicate link must fail");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    }
}

#[cfg(all(test, unix))]
mod remove_tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    /// Removing a tree with locked directories changes no file that a hard link
    /// shares with another directory.
    #[test]
    fn test_remove_dir_all_keeps_the_mode_of_hard_linked_files() {
        let dir = xqua_test_support::scratch("real-remove-hard-link");
        let kept = dir.join("kept");
        fs::write(&kept, b"x").expect("write");
        let set_mode = |path: &Path, mode| {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("mode");
        };
        set_mode(&kept, 0o444);
        let tree = dir.join("tree");
        for mode in [0o755, 0o555, 0o300, 0o000] {
            let locked = tree.join("locked");
            fs::create_dir_all(&locked).expect("dir");
            fs::hard_link(&kept, locked.join("link")).expect("hard link");
            set_mode(&locked, mode);
            RealFs.remove_dir_all(&tree).expect("remove");
            assert!(!tree.exists());
            let meta = fs::metadata(&kept).expect("kept");
            assert_eq!(meta.permissions().mode() & 0o777, 0o444, "{mode:o}");
        }
    }

    /// A path that is too long for the system does not stop the removal, neither of
    /// the long path itself nor of a locked directory next to it.
    #[test]
    fn test_remove_dir_all_of_a_deep_tree() {
        let tree = xqua_test_support::scratch("real-remove-deep").join("tree");
        for locked in [&[][..], &["a", "z"]] {
            fs::create_dir_all(&tree).expect("tree");
            let made = std::process::Command::new("sh")
                .args(["-c", &xqua_test_support::deep_tree("755")])
                .env("TMPDIR", &tree)
                .status()
                .expect("sh");
            assert!(made.success());
            for name in locked {
                let dir = tree.join(name);
                fs::create_dir(&dir).expect("dir");
                fs::write(dir.join("f"), "").expect("file");
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).expect("mode");
            }
            RealFs.remove_dir_all(&tree).expect("remove");
            assert!(!tree.exists());
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use std::process::Command;

    use super::*;

    #[cfg(windows)]
    #[test]
    fn test_drive_root_keeps_its_separator() {
        for root in ["C:\\", "C:/", "\\\\?\\C:\\", "\\"] {
            assert_eq!(strip_trailing_path_sep(Path::new(root)), None, "{root}");
        }
        assert_eq!(
            strip_trailing_path_sep(Path::new("C:\\sub\\")),
            Some(PathBuf::from("C:\\sub"))
        );
    }

    #[test]
    fn test_windows_replace_backoff_budget() {
        let total: u64 = WINDOWS_REPLACE_BACKOFF_MS.iter().copied().sum();
        assert!(
            (1_500..=2_000).contains(&total),
            "replace backoff must cover a short Defender lock, got {total}ms"
        );
        assert!(WINDOWS_REPLACE_BACKOFF_MS.len() >= 4);
    }

    #[test]
    fn test_replace_file_over_executed_pe_binary() {
        let dir = xqua_test_support::scratch("replace-executed-pe");
        let target = dir.join("target.exe");
        let exe = std::env::current_exe().expect("current_exe");
        fs::copy(&exe, &target).expect("copy exe");

        let out = Command::new(&target)
            .arg("--list")
            .output()
            .expect("execute target.exe");
        assert!(out.status.success(), "target.exe --list must exit 0");

        let replacement = dir.join("new.tmp");
        fs::write(&replacement, b"replacement-payload").expect("write tmp");
        replace_file(&replacement, &target).expect("replace executed pe");

        assert_eq!(
            fs::read(&target).expect("read target"),
            b"replacement-payload"
        );
        assert!(!replacement.exists(), "source temp must be moved");
        for entry in fs::read_dir(&dir).expect("read_dir") {
            let name = entry.expect("entry").file_name();
            assert!(
                !name.to_string_lossy().contains(".xqua-old-"),
                "backup file must not remain: {}",
                name.to_string_lossy()
            );
        }
    }

    #[test]
    fn test_replace_file_readonly_source_keeps_existing_blob_readonly() {
        let dir = xqua_test_support::scratch("replace-ro-cas-race");
        let target = dir.join("blob");
        fs::write(&target, b"published").expect("write blob");
        let mut perms = fs::metadata(&target).expect("meta").permissions();
        perms.set_readonly(true);
        fs::set_permissions(&target, perms).expect("readonly blob");

        let mut handles = Vec::new();
        for idx in 0..8 {
            let dir = dir.clone();
            let target = target.clone();
            handles.push(std::thread::spawn(move || {
                let src = dir.join(format!("src-{idx}"));
                fs::write(&src, b"published").expect("write src");
                let mut perms = fs::metadata(&src).expect("src meta").permissions();
                perms.set_readonly(true);
                fs::set_permissions(&src, perms).expect("readonly src");
                let _ = replace_file(&src, &target);
            }));
        }
        for handle in handles {
            handle.join().expect("racer joined");
        }
        assert_eq!(fs::read(&target).expect("read blob"), b"published");
        assert!(
            fs::metadata(&target)
                .expect("blob meta")
                .permissions()
                .readonly(),
            "a lost replace must not clear an already-published read-only blob"
        );
    }

    #[test]
    fn test_replace_file_no_unprotect_preserves_readonly_target() {
        let dir = xqua_test_support::scratch("replace-no-unprotect");
        let target = dir.join("blob");
        let src = dir.join("src");
        fs::write(&target, b"immutable").expect("write target");
        let mut perms = fs::metadata(&target).expect("meta").permissions();
        perms.set_readonly(true);
        fs::set_permissions(&target, perms).expect("readonly target");
        fs::write(&src, b"replacement").expect("write src");

        let err = replace_file_no_unprotect(&src, &target)
            .expect_err("must not strip readonly attribute on destination");
        assert!(
            err.kind() == io::ErrorKind::PermissionDenied || err.raw_os_error() == Some(5),
            "unexpected error: {err:?}"
        );
        assert_eq!(fs::read(&target).expect("read target"), b"immutable");
        assert!(
            fs::metadata(&target)
                .expect("meta")
                .permissions()
                .readonly(),
            "target must remain read-only"
        );
    }
}
