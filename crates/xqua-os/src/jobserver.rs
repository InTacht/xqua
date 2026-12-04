//! The engine's jobserver: one named FIFO per engine run, preloaded with
//! tokens. Children reach it by path through `--jobserver-auth=fifo:<path>`;
//! this process holds it open read-write and nonblocking, and its descriptor
//! is close-on-exec, so no child inherits it. Dropping the jobserver unlinks
//! the path.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

const POLL: Duration = Duration::from_millis(3);

/// A FIFO jobserver this process created and owns.
#[derive(Debug)]
pub struct Jobserver {
    path: PathBuf,
    file: File,
}

impl Jobserver {
    /// Make a 0600 FIFO at `path`, hold it open, and preload `tokens`. The
    /// caller removes any leftover at `path` first.
    pub fn create(path: &Path, tokens: u32) -> io::Result<Jobserver> {
        crate::sys::mkfifo(path, 0o600)?;
        let file = open_nonblocking(path)?;
        let jobserver = Jobserver {
            path: path.to_path_buf(),
            file,
        };
        for _ in 0..tokens {
            jobserver.release()?;
        }
        Ok(jobserver)
    }

    /// Take one token without waiting.
    pub fn try_acquire(&self) -> io::Result<bool> {
        let mut byte = [0u8; 1];
        loop {
            match (&self.file).read(&mut byte) {
                Ok(1) => return Ok(true),
                Ok(_) => return Ok(false),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(error) => return Err(error),
            }
        }
    }

    /// Wait for a token until `cancelled()` turns true. `Ok(false)` means
    /// cancelled with no token taken.
    pub fn acquire_until(&self, cancelled: &dyn Fn() -> bool) -> io::Result<bool> {
        loop {
            if cancelled() {
                return Ok(false);
            }
            if self.try_acquire()? {
                return Ok(true);
            }
            thread::sleep(POLL);
        }
    }

    /// Return one token.
    pub fn release(&self) -> io::Result<()> {
        loop {
            match (&self.file).write(b"+") {
                Ok(1) => return Ok(()),
                Ok(_) => return Err(io::Error::other("jobserver token write was short")),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    }

    /// The `--jobserver-auth` value: `fifo:<path>`.
    pub fn auth(&self) -> String {
        format!("fifo:{}", self.path.display())
    }

    /// The FIFO path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Jobserver {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(unix)]
fn open_nonblocking(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    // std opens with O_CLOEXEC; read-write keeps the FIFO open with no peer.
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
}

#[cfg(not(unix))]
fn open_nonblocking(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).write(true).open(path)
}
