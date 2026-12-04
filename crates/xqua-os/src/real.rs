//! Real platform seams: standard-library files, the system clocks, no faults.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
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
        crate::sync_handle(&File::open(p)?)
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
        fs::rename(from, to)
    }

    fn remove_file(&self, p: &Path) -> io::Result<()> {
        fs::remove_file(p)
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
        fs::canonicalize(p)
    }

    fn open_lock(&self, p: &Path) -> io::Result<Box<dyn LockHandle>> {
        if let Some(parent) = p.parent() {
            create_dir_all_private(parent)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(p)?;
        Ok(Box::new(RealLock {
            file,
            held: false,
            #[cfg(unix)]
            waiter: None,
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
}

struct RealLock {
    file: File,
    held: bool,
    /// A blocked kernel wait on a duplicate of `file` (same open file
    /// description, so the lock it takes is this handle's). Abandoned with the
    /// handle, it releases on its own when granted: dropping the duplicate
    /// closes the last descriptor of the description.
    #[cfg(unix)]
    waiter: Option<std::sync::mpsc::Receiver<io::Result<()>>>,
}

impl LockHandle for RealLock {
    fn try_acquire(&mut self, mode: LockMode) -> io::Result<bool> {
        let acquired = crate::sys::try_flock(&self.file, mode.is_exclusive())?;
        self.held = acquired;
        Ok(acquired)
    }

    fn release(&mut self) -> io::Result<()> {
        if self.held {
            crate::sys::unlock(&self.file)?;
            self.held = false;
        }
        Ok(())
    }

    #[cfg(unix)]
    fn acquire_within(&mut self, mode: LockMode, slice: std::time::Duration) -> io::Result<bool> {
        use std::sync::mpsc::{RecvTimeoutError, channel};
        if self.waiter.is_none() {
            let dup = self.file.try_clone()?;
            let exclusive = mode.is_exclusive();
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
                Ok(true)
            }
            Err(RecvTimeoutError::Timeout) => Ok(false),
            Err(RecvTimeoutError::Disconnected) => {
                self.waiter = None;
                Err(io::Error::other("lock wait thread ended"))
            }
        }
    }
}

impl Drop for RealLock {
    fn drop(&mut self) {
        let _ = self.release();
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
