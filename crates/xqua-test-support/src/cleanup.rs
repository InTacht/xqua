//! Removes the scratch directories of finished test processes.
//!
//! Each test process holds a lock on `<base>/<pid>.lock` until it ends, and the
//! system releases it even after a crash. The first scratch directory of a process
//! starts a thread that removes `<tag>-<pid>-<n>` where that lock is free, so no
//! test waits for it, and the end of the process may stop it at any point.
//!
//! - Without a lock file nothing is removed: the directory may belong to a running
//!   test of an older checkout.
//! - Directories made by a thread that panicked, so by a failed test, stay for
//!   [`KEEP_FAILED`]. Their names are in the lock file.
//! - Under a tracer nothing is removed, because each call would become an event of
//!   that suite's trace. The next process without a tracer does it.

use std::{
    cell::RefCell,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Mutex, Once, PoisonError},
    time::Duration,
};

const KEEP_FAILED: Duration = Duration::from_hours(24);

/// The scratch bases this process uses, each with its held lock.
static HELD: Mutex<Vec<(PathBuf, File)>> = Mutex::new(Vec::new());

thread_local! {
    static MADE: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
}

/// Call before `dir`, a scratch directory of this process, is created.
pub(crate) fn register(dir: &Path) {
    let base = dir.parent().expect("a scratch base");
    MADE.with_borrow_mut(|made| made.push(dir.to_path_buf()));
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            keep_failed();
            previous(info);
        }));
    });

    let mut held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
    if held.iter().any(|(known, _)| known == base) {
        return;
    }
    // Without a lock, for example on a filesystem that has none, the directories of
    // this process stay.
    let Ok(lock) = hold(base) else { return };
    held.push((base.to_path_buf(), lock));
    if !traced() {
        let base = base.to_path_buf();
        let _ = std::thread::Builder::new().spawn(move || sweep(&base));
    }
}

/// Note the directories of the panicking thread in the lock file.
fn keep_failed() {
    let made = MADE.try_with(RefCell::take).unwrap_or_default();
    let held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
    for dir in made {
        let lock = held.iter().find(|(base, _)| dir.parent() == Some(base));
        if let (Some((_, lock)), Some(name)) = (lock, dir.file_name()) {
            let mut lock: &File = lock;
            let _ = lock.write_all(format!("{}\n", name.display()).as_bytes());
        }
    }
}

fn lock_path(base: &Path, pid: u32) -> PathBuf {
    base.join(format!("{pid}.lock"))
}

fn open_lock(path: &Path, create: bool) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .append(true)
        .create(create)
        .open(path)
}

fn hold(base: &Path) -> io::Result<File> {
    let path = lock_path(base, std::process::id());
    loop {
        fs::create_dir_all(base)?;
        let lock = open_lock(&path, true)?;
        lock.lock()?;
        // A sweep for an earlier process with this id may have removed the file
        // between the two calls. No other process creates it again.
        if path.try_exists()? {
            return Ok(lock);
        }
    }
}

fn sweep(base: &Path) {
    // One sweep at a time: only a sweep removes lock files, so the file that it
    // opens is always the one that a new process with the same id would lock.
    let Ok(turn) = open_lock(&base.join("sweep.lock"), true) else {
        return;
    };
    if turn.try_lock().is_err() {
        return;
    }
    let Ok(entries) = fs::read_dir(base) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let pid = name.to_str().and_then(|name| name.strip_suffix(".lock"));
        if let Some(pid) = pid.and_then(number) {
            let _ = remove_finished(base, pid);
        }
    }
}

fn remove_finished(base: &Path, pid: u32) -> io::Result<()> {
    let path = lock_path(base, pid);
    let mut lock = open_lock(&path, false)?;
    // The second check is for a test of an older checkout, which holds no lock.
    if lock.try_lock().is_err() || Path::new(&format!("/proc/{pid}")).exists() {
        return Ok(());
    }
    let mut failed = String::new();
    lock.read_to_string(&mut failed)?;
    let age = lock.metadata()?.modified()?.elapsed().unwrap_or_default();
    let keep = !failed.is_empty() && age < KEEP_FAILED;
    let mut left = keep;
    for entry in fs::read_dir(base)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str().filter(|name| owner(name) == Some(pid)) else {
            continue;
        };
        // The type of a link is link, whatever it points to.
        if !entry.file_type()?.is_dir() || keep && failed.lines().any(|kept| kept == name) {
            continue;
        }
        left |= remove(&entry.path()).is_err();
    }
    if !left {
        fs::remove_file(&path)?;
    }
    Ok(())
}

/// The process id in `<tag>-<pid>-<n>`.
fn owner(name: &str) -> Option<u32> {
    let mut parts = name.rsplitn(3, '-');
    number(parts.next()?)?;
    let pid = number(parts.next()?)?;
    parts.next().filter(|tag| !tag.is_empty()).map(|_| pid)
}

fn number(text: &str) -> Option<u32> {
    text.parse().ok().filter(|n: &u32| n.to_string() == text)
}

fn remove(dir: &Path) -> io::Result<()> {
    fs::remove_dir_all(dir).or_else(|_| {
        #[cfg(unix)]
        open_dirs(dir)?;
        fs::remove_dir_all(dir)
    })
}

/// Make the directories below `dir` writable. Never a file: it can be a hard link
/// into another store.
#[cfg(unix)]
fn open_dirs(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            open_dirs(&entry.path())?;
        }
    }
    Ok(())
}

/// Whether a tracer, such as the one of `xqua test`, follows this process. Only
/// Linux has `/proc`, and `xqua` traces only there.
fn traced() -> bool {
    fs::read_to_string("/proc/self/status").is_ok_and(|status| {
        status
            .lines()
            .filter_map(|line| line.strip_prefix("TracerPid:"))
            .any(|pid| pid.trim() != "0")
    })
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use super::*;

    /// No system gives out this process id.
    const DEAD: u32 = u32::MAX;

    fn base(tag: &str) -> PathBuf {
        let base = crate::scratch(tag);
        open_lock(&lock_path(&base, DEAD), true).expect("lock file");
        base
    }

    fn dir(base: &Path, name: String) -> PathBuf {
        let dir = base.join(name);
        fs::create_dir_all(dir.join("store/v1")).expect("dir");
        fs::write(dir.join("store/v1/file"), "x").expect("file");
        dir
    }

    #[test]
    fn removes_only_directories_of_finished_processes() {
        let base = base("cleanup");
        let dead = dir(&base, format!("a-tag-{DEAD}-0"));
        let live = dir(&base, format!("tag-{}-0", DEAD - 1));
        let lock = open_lock(&lock_path(&base, DEAD - 1), true).expect("lock file");
        lock.lock().expect("lock");
        let mut stay = vec![live.clone(), dir(&base, format!("tag-{}-0", DEAD - 2))];
        for name in [
            format!("tag-{DEAD}"),
            format!("{DEAD}-0"),
            format!("-{DEAD}-0"),
            format!("tag-{DEAD}-0x"),
            format!("tag-{DEAD}-00"),
            format!("tag-{DEAD}-+1"),
            format!("tag-{DEAD}-0-old"),
        ] {
            stay.push(dir(&base, name));
        }
        let file = base.join(format!("file-{DEAD}-0"));
        fs::write(&file, "x").expect("file");
        stay.push(file);

        sweep(&base);
        assert!(!dead.exists());
        assert!(!lock_path(&base, DEAD).exists());
        for path in &stay {
            assert!(path.exists(), "{} was removed", path.display());
        }

        drop(lock);
        sweep(&base);
        assert!(!live.exists(), "its process is finished now");
    }

    #[cfg(unix)]
    #[test]
    fn opens_directories_and_follows_no_link() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let mode = |path: &Path| fs::metadata(path).expect("metadata").permissions().mode() & 0o777;
        let chmod = |path: &Path, mode| {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
        };
        let base = base("cleanup-links");
        let outside = dir(&base, "outside".into());
        let file = outside.join("store/v1/file");
        chmod(&file, 0o444);
        chmod(&outside.join("store/v1"), 0o555);

        let link = base.join(format!("link-{DEAD}-0"));
        symlink(&outside, &link).expect("link");
        let dead = dir(&base, format!("tag-{DEAD}-0"));
        symlink(&outside, dead.join("store/link")).expect("link");
        fs::hard_link(&file, dead.join("store/v1/shared")).expect("hard link");
        chmod(&dead.join("store/v1"), 0o555);
        chmod(&dead.join("store"), 0o500);

        sweep(&base);
        assert!(!dead.exists());
        assert!(link.is_symlink());
        assert_eq!(fs::read(&file).expect("file"), b"x");
        assert_eq!(mode(&file), 0o444);
        assert_eq!(mode(&outside.join("store/v1")), 0o555);
        chmod(&outside.join("store/v1"), 0o755);
    }

    #[test]
    fn keeps_directories_of_failed_tests_for_a_day() {
        let base = base("cleanup-failed");
        let failed = dir(&base, format!("tag-{DEAD}-0"));
        let passed = dir(&base, format!("tag-{DEAD}-1"));
        let mut lock = open_lock(&lock_path(&base, DEAD), false).expect("lock file");
        writeln!(lock, "tag-{DEAD}-0").expect("name");
        sweep(&base);
        assert!(failed.exists());
        assert!(!passed.exists());

        lock.set_modified(SystemTime::now() - KEEP_FAILED)
            .expect("time");
        drop(lock);
        sweep(&base);
        assert!(!failed.exists());
        assert!(!lock_path(&base, DEAD).exists());
    }

    #[test]
    fn notes_the_directories_of_a_panicking_thread() {
        let passed = crate::scratch("cleanup-passed");
        let (send, receive) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            send.send(crate::scratch("cleanup-panic")).expect("send");
            panic!("expected by this test");
        });
        assert!(thread.join().is_err());
        let failed = receive.recv().expect("directory");
        // Windows allows a read of a locked file only through the handle that locked it.
        // No panic before the statement ends: the hook takes the same mutex.
        let names = HELD
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter_mut()
            .find(|(base, _)| failed.parent() == Some(base))
            .map(|(_, lock)| {
                let mut names = String::new();
                io::Seek::rewind(lock)?;
                lock.read_to_string(&mut names).map(|_| names)
            });
        let names = names.expect("a lock").expect("names");
        let has = |dir: &Path| names.lines().any(|name| dir.ends_with(name));
        assert!(has(&failed) && !has(&passed), "{names}");
    }
}
