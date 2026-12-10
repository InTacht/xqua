//! The engine's jobserver: one named FIFO per engine run on Unix, or one named
//! Win32 semaphore per engine run on Windows, preloaded with tokens. Children
//! reach it through `--jobserver-auth=fifo:<path>` on Unix or
//! `--jobserver-auth=<name>` on Windows. Dropping the jobserver unlinks the
//! FIFO or closes the semaphore handle.

#[cfg(unix)]
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    thread,
    time::Duration,
};
use std::{
    io,
    path::{Path, PathBuf},
};

#[cfg(unix)]
const POLL: Duration = Duration::from_millis(3);

/// A jobserver this process created and owns.
#[derive(Debug)]
pub struct Jobserver {
    #[cfg(unix)]
    path: PathBuf,
    #[cfg(unix)]
    file: File,
    #[cfg(windows)]
    name: String,
    #[cfg(windows)]
    path: PathBuf,
    #[cfg(windows)]
    sem: crate::sys::WinSemaphore,
}

impl Jobserver {
    /// Make a 0600 FIFO at `path`, hold it open, and preload `tokens` (Unix).
    /// The caller removes any leftover at `path` first.
    pub fn create(path: &Path, tokens: u32) -> io::Result<Jobserver> {
        #[cfg(unix)]
        {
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
        #[cfg(windows)]
        {
            let _ = (path, tokens);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "a FIFO jobserver needs unix",
            ))
        }
    }

    /// Create a named Win32 semaphore preloaded with `tokens` (Windows).
    pub fn create_named(name: &str, tokens: usize) -> io::Result<Jobserver> {
        #[cfg(windows)]
        {
            let sem = crate::sys::WinSemaphore::create(name, tokens)?;
            Ok(Jobserver {
                name: name.to_string(),
                path: PathBuf::from(name),
                sem,
            })
        }
        #[cfg(unix)]
        {
            let _ = (name, tokens);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "a named semaphore jobserver needs windows",
            ))
        }
    }

    /// Receipt kind label: `"fifo"` on Unix, `"semaphore"` on Windows.
    pub fn kind(&self) -> &'static str {
        #[cfg(unix)]
        {
            "fifo"
        }
        #[cfg(windows)]
        {
            "semaphore"
        }
    }

    /// Take one token without waiting.
    pub fn try_acquire(&self) -> io::Result<bool> {
        #[cfg(unix)]
        {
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
        #[cfg(windows)]
        {
            self.sem.wait_ms(0)
        }
    }

    /// Wait for a token until `cancelled()` turns true. `Ok(false)` means
    /// cancelled with no token taken.
    pub fn acquire_until(&self, cancelled: &dyn Fn() -> bool) -> io::Result<bool> {
        #[cfg(unix)]
        {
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
        #[cfg(windows)]
        {
            loop {
                if cancelled() {
                    return Ok(false);
                }
                if self.sem.wait_ms(3)? {
                    return Ok(true);
                }
            }
        }
    }

    /// Return one token.
    pub fn release(&self) -> io::Result<()> {
        #[cfg(unix)]
        {
            loop {
                match (&self.file).write(b"+") {
                    Ok(1) => return Ok(()),
                    Ok(_) => return Err(io::Error::other("jobserver token write was short")),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error),
                }
            }
        }
        #[cfg(windows)]
        {
            self.sem.release()
        }
    }

    /// The `--jobserver-auth` value: `fifo:<path>` on Unix, or raw `<name>`
    /// (matching `jobserver-rs` `OpenSemaphoreA`) on Windows.
    pub fn auth(&self) -> String {
        #[cfg(unix)]
        {
            format!("fifo:{}", self.path.display())
        }
        #[cfg(windows)]
        {
            self.name.clone()
        }
    }

    /// The FIFO path on Unix, or semaphore name path on Windows.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(unix)]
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
