//! Whether bytes can still reach a file or folder without a new time stamp.
//!
//! The kernel stamps a file before it copies the bytes of a write, and only the
//! first store through a mapping. So equal times say nothing while somebody has
//! the file open for writing. A read lease does: the kernel refuses it then.

use std::{fs::File, io};

use crate::FileStat;

/// The stat of an open file, when nobody has it open for writing or mapped
/// writable and its file system (ext4) stamps `ctime` for every change by a later
/// opening. Read its bytes only after this call. `None` in every other case, also
/// for a file of another user.
///
/// A program that opens the file for writing at this very moment waits for a few
/// microseconds, or gets `EWOULDBLOCK` if it opens with `O_NONBLOCK`.
pub fn quiet_file(file: &File) -> io::Result<Option<FileStat>> {
    #[cfg(target_os = "linux")]
    if file.metadata()?.is_file() && crate::sys::on_ext4(file)? && crate::sys::has_no_writer(file) {
        return Ok(Some(crate::sys::stat_of(&file.metadata()?)));
    }
    let _ = file;
    Ok(None)
}

/// The stat of an open folder on ext4, which stamps `ctime` for every change of the
/// entries. Call it after the entries were read. `None` in every other case.
pub fn quiet_dir(dir: &File) -> io::Result<Option<FileStat>> {
    #[cfg(target_os = "linux")]
    if dir.metadata()?.is_dir() && crate::sys::on_ext4(dir)? {
        return Ok(Some(crate::sys::stat_of(&dir.metadata()?)));
    }
    let _ = dir;
    Ok(None)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::{
        fs::{self, OpenOptions},
        io::Write,
        os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
        path::{Path, PathBuf},
        sync::atomic::{AtomicBool, Ordering},
    };

    use super::*;

    /// A file on ext4, or `None` where the tests run on another file system.
    fn fixture(tag: &str) -> Option<PathBuf> {
        let dir = xqua_test_support::scratch(tag);
        let path = dir.join("file");
        fs::write(&path, "one").expect("write");
        let ext4 = crate::sys::on_ext4(&File::open(&path).expect("open")).expect("fstatfs");
        if !ext4 {
            eprintln!("skipped: {} is not on ext4", dir.display());
        }
        ext4.then_some(path)
    }

    fn quiet(path: &Path) -> bool {
        quiet_file(&File::open(path).expect("open"))
            .expect("look")
            .is_some()
    }

    fn writer(path: &Path) -> File {
        let mut options = OpenOptions::new();
        options.read(true).write(true).open(path).expect("writer")
    }

    #[test]
    fn test_open_writer_and_mapping_are_seen() {
        let Some(path) = fixture("quiet-writer") else {
            return;
        };
        assert!(quiet(&path));
        let file = writer(&path);
        assert!(!quiet(&path), "open for writing");
        let mapping = crate::sys::SharedMapping::new(&file, 3).expect("mmap");
        drop(file);
        assert!(!quiet(&path), "mapped writable after the close");
        drop(mapping);
        assert!(quiet(&path));
    }

    /// The kernel grants a lease only to the owner of a file, or to root.
    #[test]
    fn test_file_of_another_user_is_never_quiet() {
        use std::os::unix::fs::MetadataExt;
        let Some(own) = fixture("quiet-owner") else {
            return;
        };
        let uid = fs::metadata(&own).expect("stat").uid();
        let other = File::open("/etc/passwd").expect("open");
        let owner = other.metadata().expect("stat").uid();
        if uid == 0 || owner == uid || !crate::sys::on_ext4(&other).expect("fstatfs") {
            eprintln!("skipped: no file of another user on ext4");
            return;
        }
        assert_eq!(quiet_file(&other).expect("look"), None);
    }

    #[test]
    fn test_other_file_kinds_and_file_systems_are_never_quiet() {
        let Some(path) = fixture("quiet-kinds") else {
            return;
        };
        let dir = File::open(path.parent().expect("dir")).expect("dir");
        assert!(quiet_file(&dir).expect("dir as file").is_none());
        assert!(quiet_dir(&dir).expect("dir").is_some());
        let file = File::open(&path).expect("file");
        assert!(quiet_dir(&file).expect("file as dir").is_none());
        assert!(!quiet(Path::new("/proc/self/stat")));
        let shm = File::open("/dev/shm").expect("tmpfs");
        assert!(quiet_dir(&shm).expect("tmpfs").is_none());
    }

    /// A process that is started during a look inherits a copy of the descriptor
    /// until its `exec`. The lease must be gone all the same.
    #[test]
    fn test_fork_during_a_look_keeps_no_lease() {
        let Some(path) = fixture("quiet-fork") else {
            return;
        };
        let file = File::open(&path).expect("open");
        let copy = file.try_clone().expect("the copy of a child");
        assert!(quiet_file(&file).expect("look").is_some());
        drop(file);
        OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path)
            .expect("no lease is left on the copy");
        assert!(copy.as_raw_fd() >= 0);
    }

    /// The kernel signals the holder of a lease when somebody opens the file for
    /// writing. The default signal would end this process.
    #[test]
    fn test_lease_break_does_not_kill() {
        let Some(path) = fixture("quiet-break") else {
            return;
        };
        let done = AtomicBool::new(false);
        let looks = std::thread::scope(|scope| {
            let looker = scope.spawn(|| {
                let mut looks = 0u32;
                while !done.load(Ordering::Relaxed) {
                    looks += u32::from(quiet(&path));
                }
                looks
            });
            for _ in 0..1000 {
                writer(&path).write_all(b"two").expect("write");
            }
            done.store(true, Ordering::Relaxed);
            looker.join().expect("looker")
        });
        assert!(looks > 0, "no look got a lease");
    }
}
