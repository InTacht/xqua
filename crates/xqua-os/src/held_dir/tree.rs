//! Reading, copying and removing what is in a held directory. On Unix nothing here
//! uses a path a second time, so another user who changes the tree meanwhile cannot
//! lead an operation to another place.

#[cfg(unix)]
use std::ffi::OsString;
use std::{
    ffi::OsStr,
    io,
    path::{Path, PathBuf},
};

use super::HeldDir;

/// What an entry of a directory is. A link is never followed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    Link,
    /// A pipe, a socket or a device.
    Other,
}

/// An entry of a [`HeldDir`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldEntry {
    pub name: String,
    pub kind: EntryKind,
    /// Permission bits, with setuid and the like. `0o644` on Windows.
    pub mode: u32,
    /// The id of the user who owns it. `None` on Windows.
    pub owner: Option<u32>,
    /// How many names the file has.
    pub links: u64,
    pub len: u64,
}

/// Folders inside each other that are open at the same time. Every level needs an open
/// file and stack, and a job can make far more levels.
#[cfg(unix)]
const DEPTH: usize = 64;
/// Names that are read at once while a folder is emptied.
#[cfg(unix)]
const BATCH: usize = 10_000;

#[cfg(unix)]
mod unix {
    use std::fs::File;

    use super::*;
    use crate::sys::{
        self, EntryStat, chown_at, mkdir_at, move_at, names_at, open_at, rmdir_at, stat_at,
        unlink_at,
    };

    fn open_dir(dir: &File, name: &OsStr) -> io::Result<File> {
        open_at(dir, name, libc::O_RDONLY | libc::O_DIRECTORY, 0)
    }

    fn dev(dir: &File) -> io::Result<libc::dev_t> {
        let stat = stat_at(dir, OsStr::new("."))?;
        Ok(stat.ok_or(io::ErrorKind::NotFound)?.dev)
    }

    /// Open the folder `name` of `dir` to empty it. It fails if another file system is
    /// mounted there, whose files are not the ones of this folder.
    fn open_same(dir: &File, name: &OsStr) -> io::Result<File> {
        let inner = open_dir(dir, name)?;
        if dev(&inner)? == dev(dir)? {
            return Ok(inner);
        }
        Err(io::Error::other("another file system is mounted there"))
    }

    /// An error at an entry. `path` grows on the way up to the held directory.
    #[derive(Debug)]
    struct At {
        path: PathBuf,
        error: io::Error,
    }

    impl std::fmt::Display for At {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            // Quoted, because a job can give any name to its files.
            write!(f, "{:?}: {}", self.path, self.error)
        }
    }

    impl std::error::Error for At {}

    /// `error`, which came up at `name`, or below it if it has a path already.
    fn at(name: impl AsRef<Path>, error: io::Error) -> io::Error {
        let (kind, name) = (error.kind(), name.as_ref());
        let at = match error.downcast::<At>() {
            Ok(At { path, error }) => At {
                path: name.join(path),
                error,
            },
            Err(error) => At {
                path: name.to_path_buf(),
                error,
            },
        };
        io::Error::new(kind, at)
    }

    /// Whether `error` says that somebody else removed or replaced the entry meanwhile.
    fn is_gone(error: &io::Error) -> bool {
        matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
        )
    }

    fn kind(stat: &EntryStat) -> EntryKind {
        match stat.kind {
            libc::S_IFREG => EntryKind::File,
            libc::S_IFDIR => EntryKind::Dir,
            libc::S_IFLNK => EntryKind::Link,
            _ => EntryKind::Other,
        }
    }

    fn entry(name: &str, stat: &EntryStat) -> HeldEntry {
        HeldEntry {
            name: name.to_string(),
            kind: kind(stat),
            mode: stat.mode,
            owner: Some(stat.owner),
            links: stat.links,
            len: stat.size,
        }
    }

    /// A tree that is removed.
    struct Tree<'a> {
        /// Folders that are too deep move up to here.
        top: &'a File,
        /// The user who has its first folder. Only the flags of this user are taken away.
        owner: u32,
    }

    /// Do `change` to the entry `name` of `dir`. If a flag forbids it, take the flags of
    /// `owner` away and try again, also those of the folders `inside`. These are parts of
    /// the tree that is removed: a flag of any other folder is not ours to take. What is
    /// gone already is fine.
    fn force(
        dir: &File,
        name: &OsStr,
        owner: u32,
        inside: &[&File],
        change: impl Fn() -> io::Result<()>,
    ) -> io::Result<()> {
        let mut result = change();
        #[cfg(target_os = "macos")]
        if let Err(error) = &result
            && error.kind() == io::ErrorKind::PermissionDenied
        {
            let cleared = sys::clear_flags_at(dir, name, owner);
            for dir in inside {
                let _ = sys::clear_flags_at(dir, OsStr::new("."), owner);
            }
            result = change().map_err(|error| cleared.err().unwrap_or(error));
        }
        #[cfg(not(target_os = "macos"))]
        let _ = (dir, name, owner, inside);
        if let Err(error) = &result
            && error.kind() == io::ErrorKind::NotFound
        {
            result = Ok(());
        }
        result
    }

    /// Remove the entry `name` of `dir`. `inside` is `dir` if it is a part of the tree
    /// itself, see [`force`].
    fn remove(
        dir: &File,
        name: &OsStr,
        stat: &EntryStat,
        owner: u32,
        inside: &[&File],
    ) -> io::Result<()> {
        let removed = if stat.is(libc::S_IFDIR) {
            open_same(dir, name)
                .and_then(|top| empty(&Tree { top: &top, owner }, &top, DEPTH))
                .and_then(|()| force(dir, name, owner, inside, || rmdir_at(dir, name)))
        } else {
            force(dir, name, owner, inside, || unlink_at(dir, name))
        };
        removed.map_err(|error| at(name, error))
    }

    /// Remove everything in `dir`, which is the top of `tree` or a folder in it.
    fn empty(tree: &Tree<'_>, dir: &File, depth: usize) -> io::Result<()> {
        let &Tree { top, owner } = tree;
        loop {
            let names = names_at(dir, BATCH)?;
            if names.is_empty() {
                return Ok(());
            }
            for name in &names {
                let Some(stat) = stat_at(dir, name)? else {
                    continue;
                };
                let removed = if !stat.is(libc::S_IFDIR) {
                    force(dir, name, owner, &[dir], || unlink_at(dir, name))
                } else if depth == 0 {
                    let new = OsString::from(crate::random_16_hex()?);
                    let change = || move_at(dir, name, top, &new);
                    force(dir, name, owner, &[dir, top], change)
                } else {
                    open_same(dir, name)
                        .and_then(|inner| empty(tree, &inner, depth - 1))
                        .and_then(|()| force(dir, name, owner, &[dir], || rmdir_at(dir, name)))
                };
                removed.map_err(|error| at(name, error))?;
            }
        }
    }

    /// Returns how many folders of others could not be searched.
    fn remove_owned(dir: &File, user: u32, depth: usize) -> io::Result<u64> {
        let names = match names_at(dir, usize::MAX) {
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return Ok(1),
            names => names?,
        };
        let mut closed = 0;
        let own = dev(dir)?;
        for name in names {
            let Some(stat) = stat_at(dir, &name)? else {
                continue;
            };
            if stat.owner == user {
                match remove(dir, &name, &stat, user, &[]) {
                    Err(error) if is_gone(&error) => {}
                    result => result?,
                }
            } else if stat.is(libc::S_IFDIR) && stat.dev == own {
                if depth == 0 {
                    closed += 1;
                    continue;
                }
                // Another user may remove it at the same time, and the system keeps some
                // folders closed even to root.
                match open_same(dir, &name) {
                    Ok(inner) => {
                        let found = remove_owned(&inner, user, depth - 1);
                        closed += found.map_err(|error| at(&name, error))?;
                    }
                    Err(error) if is_gone(&error) => {}
                    Err(error) if error.kind() == io::ErrorKind::PermissionDenied => closed += 1,
                    Err(error) => return Err(at(&name, error)),
                }
            }
        }
        Ok(closed)
    }

    fn remove_allowed(dir: &File, owner: u32, depth: usize) -> io::Result<u64> {
        let mut left = 0;
        for name in names_at(dir, usize::MAX)? {
            let Some(stat) = stat_at(dir, &name)? else {
                continue;
            };
            if stat.is(libc::S_IFDIR) && depth > 0 {
                let removed =
                    open_same(dir, &name).and_then(|dir| remove_allowed(&dir, owner, depth - 1));
                match removed.map_err(|error| at(&name, error)) {
                    Ok(0) => {}
                    Ok(inner) => {
                        left += inner;
                        continue;
                    }
                    Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                        left += 1;
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            }
            match remove(dir, &name, &stat, owner, &[dir]) {
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => left += 1,
                result => result?,
            }
        }
        Ok(left)
    }

    fn set_owner(dir: &File, name: &OsStr, user: u32, group: u32, depth: usize) -> io::Result<()> {
        let stat = stat_at(dir, name)?.ok_or(io::ErrorKind::NotFound)?;
        if stat.is(libc::S_IFDIR) {
            if depth == 0 {
                return Err(too_deep());
            }
            let inner = open_dir(dir, name)?;
            for name in names_at(&inner, usize::MAX)? {
                set_owner(&inner, &name, user, group, depth - 1)?;
            }
        } else if stat.links != 1 {
            let message = format!("{} has a second name", Path::new(name).display());
            return Err(io::Error::other(message));
        }
        chown_at(dir, name, user, group)
    }

    pub(super) fn too_deep() -> io::Error {
        io::Error::other("too many folders inside each other")
    }

    impl HeldDir {
        /// Remove the entry `name` with everything in it, if it exists. Links are
        /// removed and not followed. It fails at a mounted file system, and the error has
        /// the whole path. On macOS it takes
        /// flags away only from what the owner of `name` has, if it has no second name.
        pub fn remove_tree(&self, name: &OsStr) -> io::Result<()> {
            self.entry(name)?;
            match stat_at(&self.dir, name)? {
                Some(stat) => remove(&self.dir, name, &stat, stat.owner, &[])
                    .map_err(|error| at(&self.path, error)),
                None => Ok(()),
            }
        }

        /// Remove everything that belongs to `user` in here and in the folders of others
        /// below. A folder of `user` goes with all its content. Returns how many folders
        /// of others were not searched, because the system keeps them closed or because
        /// they are too deep. Mounted file systems of others are not searched and do not
        /// count.
        ///
        /// `ceiling: 64 folders of others inside each other, revisit: when a job is
        /// found to leave something deeper`.
        pub fn remove_owned(&self, user: u32) -> io::Result<u64> {
            remove_owned(&self.dir, user, DEPTH).map_err(|error| at(&self.path, error))
        }

        /// Remove everything in here, except what the system does not let even root
        /// remove. Returns how many entries stayed.
        pub fn remove_allowed(&self) -> io::Result<u64> {
            let own = stat_at(&self.dir, OsStr::new("."))?.ok_or(io::ErrorKind::NotFound)?;
            remove_allowed(&self.dir, own.owner, DEPTH).map_err(|error| at(&self.path, error))
        }

        /// Give the entry `name` with everything in it to another user, itself last.
        /// Links are given and not followed. A file with a second name is an error,
        /// because that name can be elsewhere.
        pub fn set_owner(&self, name: &OsStr, user: u32, group: u32) -> io::Result<()> {
            self.entry(name)?;
            set_owner(&self.dir, name, user, group, DEPTH + 1)
        }

        /// The regular file `name`, if it has at most `limit` bytes.
        pub fn read_file(&self, name: &OsStr, limit: u64) -> io::Result<Vec<u8>> {
            use io::Read;
            self.entry(name)?;
            let file = open_at(&self.dir, name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
            let mut bytes = Vec::new();
            if !file.metadata()?.is_file() {
                return Err(io::Error::other("not a regular file"));
            }
            file.take(limit + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > limit {
                return Err(io::ErrorKind::FileTooLarge.into());
            }
            Ok(bytes)
        }

        pub(super) fn entries_impl(&self) -> io::Result<Vec<HeldEntry>> {
            let mut entries = Vec::new();
            for name in names_at(&self.dir, usize::MAX)? {
                let Some(stat) = stat_at(&self.dir, &name)? else {
                    continue;
                };
                entries.push(entry(super::text(&name)?, &stat));
            }
            Ok(entries)
        }

        pub(super) fn open_dir_impl(&self, name: &OsStr, path: PathBuf) -> io::Result<HeldDir> {
            let dir = open_dir(&self.dir, name)?;
            Ok(HeldDir { path, dir })
        }

        pub(super) fn create_dir_impl(&self, name: &OsStr) -> io::Result<()> {
            mkdir_at(&self.dir, name, 0o700)
        }

        pub(super) fn copy_file_impl(
            &self,
            name: &OsStr,
            to: &HeldDir,
            accept: &dyn Fn(&HeldEntry) -> bool,
        ) -> io::Result<bool> {
            use std::os::unix::fs::MetadataExt;
            let file = open_at(&self.dir, name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
            let meta = file.metadata()?;
            let found = HeldEntry {
                name: super::text(name)?.to_string(),
                kind: if meta.is_file() {
                    EntryKind::File
                } else {
                    EntryKind::Other
                },
                mode: meta.mode() & 0o7777,
                owner: Some(meta.uid()),
                links: meta.nlink(),
                len: meta.len(),
            };
            if found.kind != EntryKind::File || !accept(&found) {
                return Ok(false);
            }
            sys::copy_at(&file, &to.dir, name, found.mode & 0o777)?;
            Ok(true)
        }

        pub(super) fn read_link_impl(&self, name: &OsStr) -> io::Result<PathBuf> {
            sys::read_link_at(&self.dir, name)
        }

        pub(super) fn create_link_impl(&self, target: &Path, name: &OsStr) -> io::Result<()> {
            sys::symlink_at(target, &self.dir, name)
        }

        pub(super) fn set_mode_impl(&self, mode: u32) -> io::Result<()> {
            use std::os::unix::fs::PermissionsExt;
            let dir = open_dir(&self.dir, OsStr::new("."))?;
            dir.set_permissions(std::fs::Permissions::from_mode(mode))
        }
    }
}

#[cfg(not(unix))]
mod by_path {
    use super::*;
    use crate::{Fs, RealFs};

    fn read(path: &Path, name: &OsStr) -> io::Result<HeldEntry> {
        let stat = crate::file_stat(path)?.ok_or(io::ErrorKind::NotFound)?;
        let kind = match (stat.is_symlink, stat.is_dir) {
            (true, _) => EntryKind::Link,
            (_, true) => EntryKind::Dir,
            _ if RealFs.is_regular_file(path)? => EntryKind::File,
            _ => EntryKind::Other,
        };
        Ok(HeldEntry {
            name: super::text(name)?.to_string(),
            kind,
            mode: stat.mode,
            owner: None,
            links: crate::nlink(path)?.unwrap_or(0),
            len: stat.size,
        })
    }

    impl HeldDir {
        pub(super) fn entries_impl(&self) -> io::Result<Vec<HeldEntry>> {
            let entries = std::fs::read_dir(&self.path)?;
            entries
                .map(|entry| {
                    let entry = entry?;
                    read(&entry.path(), &entry.file_name())
                })
                .collect()
        }

        pub(super) fn open_dir_impl(&self, name: &OsStr, path: PathBuf) -> io::Result<HeldDir> {
            match read(&path, name)?.kind {
                EntryKind::Dir => HeldDir::open(&path),
                _ => Err(io::ErrorKind::NotADirectory.into()),
            }
        }

        pub(super) fn create_dir_impl(&self, name: &OsStr) -> io::Result<()> {
            std::fs::create_dir(self.path.join(name))
        }

        pub(super) fn copy_file_impl(
            &self,
            name: &OsStr,
            to: &HeldDir,
            accept: &dyn Fn(&HeldEntry) -> bool,
        ) -> io::Result<bool> {
            let path = self.path.join(name);
            let found = read(&path, name)?;
            if found.kind != EntryKind::File || !accept(&found) {
                return Ok(false);
            }
            let (new, mode) = (to.path.join(name), found.mode & 0o777);
            crate::share_file_with_mode(&RealFs, &path, &new, mode, false, crate::Sharing::Reflink)
                .map(|_| true)
        }

        pub(super) fn read_link_impl(&self, name: &OsStr) -> io::Result<PathBuf> {
            RealFs.read_link(&self.path.join(name))
        }

        pub(super) fn create_link_impl(&self, target: &Path, name: &OsStr) -> io::Result<()> {
            RealFs.create_symlink(target, &self.path.join(name))
        }

        pub(super) fn set_mode_impl(&self, _mode: u32) -> io::Result<()> {
            Ok(())
        }
    }
}

fn text(name: &OsStr) -> io::Result<&str> {
    name.to_str().ok_or_else(|| {
        let message = format!("{} is not text", Path::new(name).display());
        io::Error::new(io::ErrorKind::InvalidData, message)
    })
}

impl HeldDir {
    /// Everything in here. A name that is not UTF-8 is an error.
    pub fn entries(&self) -> io::Result<Vec<HeldEntry>> {
        self.entries_impl()
    }

    /// Open the folder `name`, which must not be a link.
    pub fn open_dir(&self, name: &OsStr) -> io::Result<HeldDir> {
        let path = self.entry(name)?;
        self.open_dir_impl(name, path)
    }

    /// Create the folder `name`, private to the user. It must not exist.
    pub fn create_dir(&self, name: &OsStr) -> io::Result<HeldDir> {
        let path = self.entry(name)?;
        self.create_dir_impl(name)?;
        self.open_dir_impl(name, path)
    }

    /// Copy the regular file `name` into `to` under the same name, which must be new
    /// there, copy-on-write where the file system can. The copy belongs to this user and
    /// has the permissions of the file, without setuid bits.
    ///
    /// `accept` sees the file that was opened. Returns whether it was copied.
    pub fn copy_file(
        &self,
        name: &OsStr,
        to: &HeldDir,
        accept: &dyn Fn(&HeldEntry) -> bool,
    ) -> io::Result<bool> {
        self.entry(name)?;
        self.copy_file_impl(name, to, accept)
    }

    /// Where the link `name` leads to.
    pub fn read_link(&self, name: &OsStr) -> io::Result<PathBuf> {
        self.entry(name)?;
        self.read_link_impl(name)
    }

    /// Create the link `name` that leads to `target`.
    pub fn create_link(&self, target: &Path, name: &OsStr) -> io::Result<()> {
        self.entry(name)?;
        self.create_link_impl(target, name)
    }

    /// Set the Unix permissions of this directory itself. Nothing on Windows.
    pub fn set_mode(&self, mode: u32) -> io::Result<()> {
        self.set_mode_impl(mode)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::{
        fs,
        os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    };

    use super::*;

    fn scratch(tag: &str) -> (PathBuf, HeldDir, u32) {
        let dir = fs::canonicalize(xqua_test_support::scratch(tag)).expect("scratch");
        let held = HeldDir::open(&dir).expect("open");
        let user = fs::metadata(&dir).expect("meta").uid();
        (dir, held, user)
    }

    #[test]
    fn remove_tree_follows_no_link_and_bounds_its_depth() {
        let (dir, held, _) = scratch("tree-remove");
        fs::create_dir_all(dir.join("other/sub")).expect("other");
        fs::write(dir.join("other/kept"), "kept").expect("file");
        // Far deeper than folders are opened at the same time.
        let home = dir.join("home");
        fs::create_dir(&home).expect("home");
        let script = "n=$(printf 'd/%.0s' $(seq 100)) && cd \"$TMPDIR\" && for i in 1 2 3 4 5 6 7 8 9 10; do mkdir -p $n && cd -P $n || exit 1; done && : > f";
        xqua_test_support::sh_with_tmpdir(script, &home);
        symlink(dir.join("other"), home.join("link")).expect("link");
        symlink(dir.join("other/kept"), home.join("file")).expect("link");
        std::os::unix::net::UnixListener::bind(home.join("s")).expect("socket");
        held.remove_tree(OsStr::new("home")).expect("remove");
        assert!(!home.exists());
        assert!(dir.join("other/sub").is_dir());
        // A link itself.
        symlink(dir.join("other"), &home).expect("link");
        held.remove_tree(OsStr::new("home")).expect("remove");
        assert!(fs::symlink_metadata(&home).is_err());
        assert_eq!(fs::read(dir.join("other/kept")).expect("read"), b"kept");
        held.remove_tree(OsStr::new("home")).expect("repeat");
        for name in ["", ".", "..", "a/b", "/"] {
            held.remove_tree(OsStr::new(name)).expect_err(name);
        }
    }

    #[test]
    fn only_entries_of_the_user_are_removed() {
        let (dir, held, user) = scratch("tree-owned");
        fs::create_dir_all(dir.join("a/b")).expect("dir");
        fs::write(dir.join("a/b/f"), "f").expect("file");
        assert_eq!(held.remove_owned(user + 1).expect("other user"), 0);
        assert!(dir.join("a/b/f").exists());
        held.remove_owned(user).expect("own user");
        assert_eq!(fs::read_dir(&dir).expect("list").count(), 0);
        fs::create_dir_all(dir.join("a/b")).expect("dir");
        assert_eq!(held.remove_allowed().expect("all"), 0);
        assert_eq!(fs::read_dir(&dir).expect("list").count(), 0);
    }

    /// A flag stops root too. Of others it is not ours to take, and a second name can be
    /// anywhere.
    #[cfg(target_os = "macos")]
    #[test]
    fn only_own_flags_are_taken_away() {
        let (dir, held, _) = scratch("tree-flags");
        // Otherwise a failure leaves files that nobody can remove.
        struct Unlock(PathBuf);
        impl Drop for Unlock {
            fn drop(&mut self) {
                let mut command = std::process::Command::new("/usr/bin/chflags");
                let _ = command.args(["-R", "-P", "nouchg"]).arg(&self.0).status();
            }
        }
        let _unlock = Unlock(dir.clone());
        let flags = |args: &[&str]| {
            let mut command = std::process::Command::new("/usr/bin/chflags");
            assert!(
                command
                    .args(args)
                    .current_dir(&dir)
                    .status()
                    .expect("run")
                    .success()
            );
        };
        fs::create_dir_all(dir.join("home/sub")).expect("dir");
        fs::write(dir.join("home/sub/f"), "f").expect("file");
        symlink("/nowhere", dir.join("home/link")).expect("link");
        std::os::unix::net::UnixListener::bind(dir.join("home/s")).expect("socket");
        let locked = ["home/link", "home/s", "home/sub/f", "home/sub", "home"];
        flags(&[&["-h", "uchg"], &locked[..]].concat());
        held.remove_tree(OsStr::new("home")).expect("own flags");
        fs::create_dir_all(dir.join("home/in")).expect("dir");
        fs::write(dir.join("elsewhere"), "f").expect("file");
        fs::hard_link(dir.join("elsewhere"), dir.join("home/in/f")).expect("hard link");
        flags(&["uchg", "elsewhere"]);
        let error = held
            .remove_tree(OsStr::new("home"))
            .expect_err("a second name");
        let path = format!("{:?}: it is locked", dir.join("home/in/f"));
        assert!(error.to_string().starts_with(&path), "{error}");
        fs::remove_file(dir.join("elsewhere")).expect_err("the flag stays");
        flags(&["nouchg", "elsewhere"]);
        held.remove_tree(OsStr::new("home")).expect("no flag");
        assert!(dir.join("elsewhere").exists());
    }

    #[test]
    fn closed_folders_of_others_are_counted() {
        let (dir, held, user) = scratch("tree-closed");
        fs::create_dir_all(dir.join("closed/in")).expect("dir");
        fs::set_permissions(dir.join("closed"), fs::Permissions::from_mode(0o000)).expect("mode");
        let found = held.remove_owned(user + 1).expect("search");
        fs::set_permissions(dir.join("closed"), fs::Permissions::from_mode(0o700)).expect("mode");
        // Nothing is closed to root.
        assert_eq!(found, u64::from(user != 0));
        // It did not find everything of the user, so it must not look like a success.
        fs::set_permissions(dir.join("closed"), fs::Permissions::from_mode(0o500)).expect("mode");
        let removed = held.remove_owned(user);
        fs::set_permissions(dir.join("closed"), fs::Permissions::from_mode(0o700)).expect("mode");
        assert_eq!(removed.is_err(), user != 0);
        if let Err(error) = removed {
            let path = format!("{:?}: ", dir.join("closed/in"));
            assert!(error.to_string().starts_with(&path), "{error}");
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        }
    }

    #[test]
    fn set_owner_refuses_a_file_with_a_second_name() {
        let (dir, held, user) = scratch("tree-owner");
        let group = fs::metadata(&dir).expect("meta").gid();
        fs::create_dir_all(dir.join("home/sub")).expect("dir");
        fs::write(dir.join("home/sub/f"), "f").expect("file");
        symlink("/nowhere", dir.join("home/link")).expect("link");
        let name = OsStr::new("home");
        held.set_owner(name, user, group).expect("own user");
        fs::hard_link(dir.join("home/sub/f"), dir.join("elsewhere")).expect("hard link");
        held.set_owner(name, user, group).expect_err("second name");
    }

    #[test]
    fn copy_file_checks_the_file_that_it_opened() {
        let (dir, held, user) = scratch("tree-copy");
        let to = held.create_dir(OsStr::new("to")).expect("dir");
        let name = OsStr::new("f");
        fs::write(dir.join("f"), "text").expect("file");
        fs::set_permissions(dir.join("f"), fs::Permissions::from_mode(0o4755)).expect("mode");
        assert!(!held.copy_file(name, &to, &|_| false).expect("refused"));
        let own = |entry: &HeldEntry| entry.owner == Some(user) && entry.links == 1;
        assert!(held.copy_file(name, &to, &own).expect("copy"));
        let copy = dir.join("to/f");
        assert_eq!(fs::read(&copy).expect("read"), b"text");
        assert_eq!(fs::metadata(&copy).expect("meta").mode() & 0o7777, 0o755);
        held.copy_file(name, &to, &own).expect_err("it exists");
        symlink("f", dir.join("link")).expect("link");
        held.copy_file(OsStr::new("link"), &to, &|_| true)
            .expect_err("a link");
        held.open_dir(OsStr::new("link")).expect_err("a link");
        assert_eq!(held.read_file(name, 4).expect("read"), b"text");
        held.read_file(name, 3).expect_err("too large");
        held.read_file(OsStr::new("link"), 9).expect_err("a link");
    }
}
