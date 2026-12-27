//! Who holds a lock file.

use std::path::Path;

/// The process that holds a lock file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockHolder {
    /// Its process ID.
    pub pid: u32,
    /// Its command line, empty if it cannot be read.
    pub argv: Vec<String>,
    /// Whether it started this process, directly or through others.
    pub is_ancestor: bool,
}

/// The process that holds the lock file `path`. `None` if nobody holds it or the
/// system does not say.
/// `ceiling: only Linux lists the holders, revisit: when a message must name them
/// elsewhere`.
pub fn lock_holder(path: &Path) -> Option<LockHolder> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(path).ok()?;
        let id = format!(
            "{:02x}:{:02x}:{}",
            libc::major(meta.dev()),
            libc::minor(meta.dev()),
            meta.ino()
        );
        let pid = holder_in(&std::fs::read_to_string("/proc/locks").ok()?, &id)?;
        let argv = std::fs::read(format!("/proc/{pid}/cmdline"))
            .unwrap_or_default()
            .split(|byte| *byte == 0)
            .filter(|word| !word.is_empty())
            .map(|word| String::from_utf8_lossy(word).into_owned())
            .collect();
        Some(LockHolder {
            pid,
            argv,
            is_ancestor: is_ancestor(pid),
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        None
    }
}

/// The holder of the file `id` in the text of `/proc/locks`. A line with `->` is a
/// process that waits.
#[cfg(target_os = "linux")]
fn holder_in(locks: &str, id: &str) -> Option<u32> {
    locks.lines().find_map(|line| {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            [_, "FLOCK", _, _, pid, file, ..] if *file == id => pid.parse().ok(),
            _ => None,
        }
    })
}

#[cfg(target_os = "linux")]
fn is_ancestor(pid: u32) -> bool {
    let mut at = std::process::id();
    while at > 1 {
        let Ok(status) = std::fs::read_to_string(format!("/proc/{at}/status")) else {
            return false;
        };
        let parent = status
            .lines()
            .find_map(|line| line.strip_prefix("PPid:"))
            .and_then(|parent| parent.trim().parse().ok());
        match parent {
            Some(parent) if parent == pid => return true,
            Some(parent) => at = parent,
            None => return false,
        }
    }
    false
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::{holder_in, is_ancestor, lock_holder};

    #[test]
    fn test_lock_holder_is_not_a_waiter() {
        let locks = "1: POSIX  ADVISORY  WRITE 7 08:20:5 0 EOF\n\
                     2: FLOCK  ADVISORY  WRITE 8 08:20:6 0 EOF\n\
                     3: FLOCK  ADVISORY  WRITE 9 08:20:5 0 EOF\n\
                     3: -> FLOCK  ADVISORY  WRITE 10 08:20:5 0 EOF\n";
        assert_eq!(holder_in(locks, "08:20:5"), Some(9));
        assert_eq!(holder_in(locks, "08:20:7"), None);
    }

    #[test]
    fn test_lock_holder_of_a_file() {
        let path = xqua_test_support::scratch("lock-holder").join("lock");
        let file = std::fs::File::create(&path).expect("create");
        assert_eq!(lock_holder(&path), None);
        assert!(crate::sys::try_flock(&file, true).expect("lock"));
        let holder = lock_holder(&path).expect("holder");
        assert_eq!(holder.pid, std::process::id());
        assert!(!holder.argv.is_empty());
        assert!(!holder.is_ancestor);
        assert!(is_ancestor(std::os::unix::process::parent_id()));
    }
}
