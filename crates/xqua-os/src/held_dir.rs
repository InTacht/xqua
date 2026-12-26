//! A directory that stays the same one while its path can change.

use std::{
    ffi::OsStr,
    fs::File,
    io,
    path::{Component, Path, PathBuf},
};

use crate::FileStat;

mod tree;

pub use tree::{EntryKind, HeldEntry};

/// An open directory. On Unix every operation acts in the directory that was
/// opened, whatever its path names later, and follows no link.
///
/// `ceiling: on Windows the operations use the path again, so callers check it for
/// links first and nothing else may change it, revisit: when std or windows-sys
/// offers file operations relative to a directory handle`.
#[derive(Debug)]
pub struct HeldDir {
    path: PathBuf,
    #[cfg(unix)]
    dir: File,
}

impl HeldDir {
    /// Open the directory at the absolute `path` and create what is missing. On
    /// Unix it is an error if any component of `path` is a link.
    pub fn create(path: &Path) -> io::Result<Self> {
        let named =
            |error: io::Error| io::Error::new(error.kind(), format!("{}: {error}", path.display()));
        if !path.is_absolute() {
            return Err(named(io::ErrorKind::InvalidInput.into()));
        }
        #[cfg(not(unix))]
        std::fs::create_dir_all(path).map_err(named)?;
        Ok(Self {
            #[cfg(unix)]
            dir: crate::sys::hold_dir(path).map_err(named)?,
            path: path.to_path_buf(),
        })
    }

    /// Open the directory `path` below `root` and create what is missing. On Unix it is
    /// an error if a component below `root` is a link; `root` itself may have links.
    pub fn create_below(root: &Path, path: &Path) -> io::Result<Self> {
        let named =
            |error: io::Error| io::Error::new(error.kind(), format!("{}: {error}", path.display()));
        let rest = path
            .strip_prefix(root)
            .map_err(|_| named(io::ErrorKind::InvalidInput.into()))?;
        std::fs::create_dir_all(root).map_err(named)?;
        #[cfg(not(unix))]
        {
            refuse_links(root, rest).map_err(named)?;
            std::fs::create_dir_all(root.join(rest)).map_err(named)?;
        }
        Ok(Self {
            #[cfg(unix)]
            dir: crate::sys::hold_dir_below(root, rest).map_err(named)?,
            path: path.to_path_buf(),
        })
    }

    /// Open the existing directory at the absolute `path`. On Unix it is an error if
    /// any component of `path` is a link, so `path` has to be canonical.
    pub fn open(path: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        let opened = crate::sys::hold_existing_dir(path);
        #[cfg(not(unix))]
        let opened = std::fs::read_dir(path);
        let opened = opened
            .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", path.display())));
        Ok(Self {
            #[cfg(unix)]
            dir: opened?,
            path: {
                #[cfg(not(unix))]
                opened?;
                path.to_path_buf()
            },
        })
    }

    /// Like [`HeldDir::create_below`] for a directory that must exist.
    pub(crate) fn open_below(root: &Path, path: &Path) -> io::Result<Self> {
        let rest = path
            .strip_prefix(root)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        #[cfg(not(unix))]
        refuse_links(root, rest)?;
        Ok(Self {
            #[cfg(unix)]
            dir: crate::sys::hold_existing_dir_below(root, rest)?,
            path: root.join(rest),
        })
    }

    /// The path that was opened.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Fail unless the path still names this directory.
    #[cfg(unix)]
    pub(crate) fn check_path(&self) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let (now, held) = (std::fs::metadata(&self.path)?, self.dir.metadata()?);
        if (now.dev(), now.ino()) == (held.dev(), held.ino()) {
            return Ok(());
        }
        Err(io::Error::other(format!(
            "{} is not the directory that was prepared",
            self.path.display()
        )))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        std::os::fd::AsFd::as_fd(&self.dir)
    }

    /// The path of the entry `name`, which must be one plain component.
    fn entry(&self, name: &OsStr) -> io::Result<PathBuf> {
        let mut parts = Path::new(name).components();
        match (parts.next(), parts.next()) {
            (Some(Component::Normal(part)), None) if part == name => Ok(self.path.join(name)),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not the name of a file", Path::new(name).display()),
            )),
        }
    }

    /// Create the file `name` for writing, private to the user. It must not exist.
    pub fn create_new(&self, name: &OsStr) -> io::Result<File> {
        let path = self.entry(name)?;
        #[cfg(unix)]
        {
            let _ = path;
            let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL;
            crate::sys::open_at(&self.dir, name, flags, 0o600)
        }
        #[cfg(not(unix))]
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
    }

    /// Rename the file `from` to `to` and replace what is there.
    pub fn replace(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
        let paths = (self.entry(from)?, self.entry(to)?);
        #[cfg(unix)]
        {
            let _ = paths;
            crate::sys::rename_at(&self.dir, from, to)
        }
        #[cfg(not(unix))]
        crate::replace_file(&paths.0, &paths.1)
    }

    /// Remove the file or link `name`.
    pub fn remove_file(&self, name: &OsStr) -> io::Result<()> {
        let path = self.entry(name)?;
        #[cfg(unix)]
        {
            let _ = path;
            crate::sys::unlink_at(&self.dir, name)
        }
        #[cfg(not(unix))]
        std::fs::remove_file(path)
    }

    /// Replace the file `name` with one of `bytes` and the Unix mode `mode`: the old
    /// file or the new one after a crash, never a part.
    pub fn write(&self, name: &OsStr, bytes: &[u8], mode: u32) -> io::Result<()> {
        use std::io::Write;
        self.entry(name)?;
        #[cfg(unix)]
        self.remove_old_parts_once();
        let temp = std::ffi::OsString::from(format!(".{}{PART}", crate::random_16_hex()?));
        let written = self.create_new(&temp).and_then(|mut file| {
            // Tells `remove_old_parts` that the file is in use.
            #[cfg(unix)]
            let _ = file.try_lock();
            file.write_all(bytes)?;
            crate::sync_handle(&file)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(std::fs::Permissions::from_mode(mode))?;
            }
            #[cfg(not(unix))]
            let _ = mode;
            drop(file);
            self.replace(&temp, name)
        });
        if let Err(error) = written {
            let _ = self.remove_file(&temp);
            return Err(error);
        }
        self.sync()
    }

    /// [`HeldDir::remove_old_parts`] on the first write of this process in the
    /// directory, so many files in one directory cost one listing.
    #[cfg(unix)]
    fn remove_old_parts_once(&self) {
        use std::{collections::BTreeSet, os::unix::fs::MetadataExt, sync::Mutex, time::Duration};
        static SEEN: Mutex<BTreeSet<(u64, u64)>> = Mutex::new(BTreeSet::new());
        let Ok(meta) = self.dir.metadata() else {
            return;
        };
        let first = SEEN
            .lock()
            .is_ok_and(|mut seen| seen.insert((meta.dev(), meta.ino())));
        if first {
            self.remove_old_parts(Duration::from_secs(3600));
        }
    }

    /// Remove the parts that killed runs of [`HeldDir::write`] left. A writer locks its
    /// part until it is complete, and the system drops the lock when the process dies.
    /// `age` since the last change covers the moments right before the lock and right
    /// after it.
    ///
    /// `ceiling: not on Windows, where parts of killed runs stay, revisit: when an open
    /// file can be renamed there`.
    #[cfg(unix)]
    fn remove_old_parts(&self, age: std::time::Duration) {
        use std::os::unix::fs::MetadataExt;
        let Ok(entries) = std::fs::read_dir(&self.path) else {
            return;
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |now| now.as_secs() as i64);
        for name in entries.flatten().map(|entry| entry.file_name()) {
            if !is_part(&name) {
                continue;
            }
            let flags = libc::O_RDONLY | libc::O_NONBLOCK;
            let Ok(file) = crate::sys::open_at(&self.dir, &name, flags, 0) else {
                continue;
            };
            let old = file.metadata().is_ok_and(|meta| {
                meta.is_file() && now.saturating_sub(meta.ctime()) >= age.as_secs() as i64
            });
            if old && file.try_lock().is_ok() {
                let _ = self.remove_file(&name);
            }
        }
    }

    /// Write the file `name` anew and return its metadata, whose times come from
    /// the clock of the file system.
    pub fn touch(&self, name: &OsStr) -> io::Result<FileStat> {
        #[cfg(unix)]
        {
            use std::io::Write;
            match self.remove_file(name) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => {}
            }
            let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL;
            let mut file = crate::sys::open_at(&self.dir, name, flags, 0o666)?;
            file.write_all(b"clock")?;
            Ok(crate::sys::stat_of(&file.metadata()?))
        }
        #[cfg(not(unix))]
        {
            let path = self.entry(name)?;
            crate::touch_mtime(&path)?;
            crate::file_stat(&path)?.ok_or_else(|| io::ErrorKind::NotFound.into())
        }
    }

    /// Make changes of the entries durable, where the platform can.
    pub fn sync(&self) -> io::Result<()> {
        #[cfg(unix)]
        {
            let flags = libc::O_RDONLY | libc::O_DIRECTORY;
            crate::sync_handle(&crate::sys::open_at(&self.dir, OsStr::new("."), flags, 0)?)
        }
        #[cfg(not(unix))]
        crate::sync_dir_path(&self.path)
    }
}

/// The end of the name of a file that [`HeldDir::write`] has not finished.
const PART: &str = ".xqua-part";

/// Whether [`HeldDir::write`] makes files with this name.
#[cfg(unix)]
fn is_part(name: &OsStr) -> bool {
    name.to_str()
        .and_then(|name| name.strip_prefix('.')?.strip_suffix(PART))
        .is_some_and(|id| {
            id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// Refuse a link in `root/rest`, as far as it exists.
#[cfg(not(unix))]
fn refuse_links(root: &Path, rest: &Path) -> io::Result<()> {
    use crate::Fs;
    let mut path = root.to_path_buf();
    for part in rest.components() {
        if !matches!(part, Component::Normal(_)) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        path.push(part);
        match crate::RealFs.is_symlink(&path) {
            Ok(true) => {
                return Err(io::Error::other(format!("{} is a link", path.display())));
            }
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    Ok(())
}

/// By path, as the paths of a sandbox policy are compared.
impl PartialEq for HeldDir {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path
    }
}

impl Eq for HeldDir {}

#[cfg(test)]
mod tests {
    use std::{fs, io::Write};

    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = xqua_test_support::scratch(tag);
        crate::simplify_windows_verbatim(fs::canonicalize(dir).expect("scratch"))
    }

    #[test]
    fn held_dir_creates_replaces_and_removes() {
        let path = scratch("held-dir").join("a/b");
        let dir = HeldDir::create(&path).expect("create");
        HeldDir::create(&path).expect("open again");
        let (new, old) = (OsStr::new("new"), OsStr::new("old"));
        fs::write(path.join("old"), "1").expect("old");
        dir.create_new(new)
            .and_then(|mut file| file.write_all(b"2"))
            .expect("new");
        assert!(dir.create_new(new).is_err(), "the file exists");
        dir.replace(new, old).expect("replace");
        assert_eq!(fs::read(path.join("old")).expect("read"), b"2");
        dir.touch(old).expect("touch an existing file");
        dir.touch(new).expect("touch a missing file");
        dir.sync().expect("sync");
        dir.remove_file(old).expect("remove");
        assert!(!path.join("old").exists());
        for name in ["", ".", "..", "x/y", "x/", "/x"] {
            assert!(dir.create_new(OsStr::new(name)).is_err(), "{name:?}");
            assert!(dir.replace(new, OsStr::new(name)).is_err(), "{name:?}");
        }
        assert!(HeldDir::create(Path::new("relative")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn held_dir_stays_the_same_when_its_path_changes() {
        use std::os::unix::fs::symlink;
        let root = scratch("held-dir-swap");
        let (inside, other) = (root.join("a/b"), root.join("other"));
        fs::create_dir_all(other.join("b")).expect("other");
        fs::write(other.join("b/kept"), "kept").expect("kept");
        let dir = HeldDir::create(&inside).expect("create");
        fs::rename(root.join("a"), root.join("moved")).expect("move");
        symlink(&other, root.join("a")).expect("link");

        dir.create_new(OsStr::new("file")).expect("create file");
        dir.replace(OsStr::new("file"), OsStr::new("kept"))
            .expect("replace");
        dir.touch(OsStr::new("clock")).expect("touch");
        assert!(root.join("moved/b/clock").exists());
        dir.remove_file(OsStr::new("kept")).expect("remove");
        let names: Vec<_> = fs::read_dir(other.join("b"))
            .expect("list")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(names, ["kept"]);
        assert_eq!(fs::read(other.join("b/kept")).expect("read"), b"kept");

        // A link anywhere in the path is refused, also when the rest is missing.
        assert!(HeldDir::create(&inside).is_err());
        assert!(HeldDir::create(&root.join("a/new/dir")).is_err());
        assert!(!other.join("new").exists());
    }

    #[cfg(unix)]
    #[test]
    fn create_below_allows_links_only_in_the_root() {
        use std::os::unix::fs::symlink;
        let root = scratch("held-dir-below");
        fs::create_dir_all(root.join("real/other")).expect("other");
        symlink(root.join("real"), root.join("home")).expect("link root");
        symlink("other", root.join("real/link")).expect("link below");
        let home = root.join("home");
        HeldDir::create_below(&home, &home.join("a/b")).expect("create");
        assert!(root.join("real/a/b").is_dir());
        for path in [home.join("link"), home.join("link/c"), home.join("a/../a")] {
            assert!(HeldDir::create_below(&home, &path).is_err(), "{path:?}");
        }
        assert!(HeldDir::create_below(&home, &root).is_err());
        assert!(!root.join("real/other/c").exists());
    }

    #[cfg(unix)]
    #[test]
    fn write_below_never_follows_a_link_or_leaves_a_part() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        use crate::{Fs, RealFs};
        let root = scratch("held-dir-write");
        let ws = root.join("ws");
        fs::create_dir_all(&ws).expect("workspace");
        fs::create_dir_all(root.join("other")).expect("other");
        fs::write(root.join("other/kept"), "kept").expect("kept");
        symlink("../other", ws.join("dir")).expect("link");
        symlink("../other/kept", ws.join("file")).expect("link");
        for allowed in [Some(ws.as_path()), None] {
            let write = |rel: &str| RealFs.write_below(allowed, &ws.join(rel), b"new", 0o755);
            assert!(write("dir/kept").is_err());
            assert!(write("dir/new/file").is_err());
            write("file").expect("replace the link itself");
            write("a/b").expect("write in a new directory");
            for rel in ["file", "a/b"] {
                let meta = fs::symlink_metadata(ws.join(rel)).expect("written");
                assert!(meta.is_file(), "{rel}");
                assert_eq!(meta.permissions().mode() & 0o7777, 0o755, "{rel}");
            }
        }
        assert!(RealFs.remove_below(&ws, &ws.join("dir/kept")).is_err());
        // A directory cannot be replaced, and the part is removed again.
        assert!(
            RealFs
                .write_below(Some(&ws), &ws.join("a"), b"x", 0o644)
                .is_err()
        );
        RealFs.remove_below(&ws, &ws.join("a/b")).expect("remove");
        RealFs
            .remove_below(&ws, &ws.join("dir"))
            .expect("remove a link");
        let mut left: Vec<_> = fs::read_dir(&ws)
            .expect("list")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        left.sort();
        assert_eq!(left, ["a", "file"]);
        assert_eq!(fs::read_dir(root.join("other")).expect("list").count(), 1);
        assert_eq!(fs::read(root.join("other/kept")).expect("read"), b"kept");
    }

    #[cfg(unix)]
    #[test]
    fn old_parts_are_removed_and_others_kept() {
        use std::time::Duration;
        let path = scratch("held-dir-parts");
        let part = |id: char| format!(".{}{PART}", id.to_string().repeat(32));
        let (left, live) = (part('a'), part('b'));
        fs::write(path.join(&left), "").expect("left");
        let writer = File::create(path.join(&live)).expect("live");
        writer.try_lock().expect("lock");
        fs::create_dir(path.join(part('c'))).expect("directory");
        std::os::unix::fs::symlink(&live, path.join(part('d'))).expect("link");
        // Upper case, but no letter from above: macOS ignores case in file names.
        for name in [".abc.xqua-part", &part('E'), &part('g'), &part('a')[1..]] {
            fs::write(path.join(name), "").expect("other name");
        }
        let count = || fs::read_dir(&path).expect("list").count();
        let dir = HeldDir::create(&path).expect("open");

        // A part that just changed may belong to a writer before or after its lock.
        dir.write(OsStr::new("new"), b"", 0o644).expect("write");
        assert_eq!(count(), 9);
        dir.remove_old_parts(Duration::ZERO);
        assert!(!path.join(&left).exists());
        assert_eq!(count(), 8);
        drop(writer);
        // A process that another test starts meanwhile has the lock until its `exec`.
        let start = std::time::Instant::now();
        while path.join(&live).exists() {
            assert!(start.elapsed() < Duration::from_secs(20), "still there");
            dir.remove_old_parts(Duration::ZERO);
            std::thread::yield_now();
        }
        assert_eq!(count(), 7);
    }

    #[cfg(unix)]
    #[test]
    fn touch_never_writes_through_an_entry() {
        let root = scratch("held-dir-touch");
        let target = root.join("target");
        fs::write(&target, "kept").expect("target");
        let dir = HeldDir::create(&root.join("clock")).expect("create");
        std::os::unix::fs::symlink(&target, root.join("clock/link")).expect("link");
        fs::hard_link(&target, root.join("clock/hard")).expect("hard link");
        for name in ["link", "hard"] {
            dir.touch(OsStr::new(name)).expect("touch");
        }
        assert_eq!(fs::read(&target).expect("read"), b"kept");
    }
}
