//! Paths that a user grants to one sandboxed command.
//!
//! [`GrantSpec`] is text that passed the checks no machine is needed for.
//! [`PathGrants`] is the same text resolved and checked against the live file
//! system. A sandbox takes grants only as [`PathGrants`]. On Linux each of them
//! holds the descriptor that was checked, and the sandbox rule is made from that
//! descriptor, so a path swapped afterwards changes nothing.
//!
//! Whether a path lies inside another one is decided by file identity along the
//! whole path, not by text. On Linux the mount table is compared as well, because
//! a bind mount can show a protected directory under another name.

use std::{
    ffi::{OsStr, OsString},
    io::{self, Read},
    path::{Component, Path, PathBuf},
};

use crate::{Error, Fs, Result, fskind::Coord};

/// Set in the environment of every cached action.
const IN_ACTION_ENV: &str = "XQUA_IN_ACTION";
/// Most grants that one command may have.
pub const MAX_GRANTS: usize = 32;

/// What a grant allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantAccess {
    /// Read and execute.
    ReadOnly,
    /// Read, write, execute, create, and delete.
    ReadWrite,
}

impl GrantAccess {
    /// Stable spelling: `ro` or `rw`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "ro",
            Self::ReadWrite => "rw",
        }
    }
}

/// A grant as written, with valid syntax. Whether it is allowed is not known yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantSpec {
    access: GrantAccess,
    declared: String,
}

impl GrantSpec {
    /// Check the syntax rules that are the same on every OS.
    pub fn parse(access: GrantAccess, declared: &str) -> Result<Self> {
        let spec = Self {
            access,
            declared: declared.to_string(),
        };
        check_text(declared).map_err(|why| spec.refuse("grant.bad_syntax", why))?;
        let anchored = if let Some(rest) = declared.strip_prefix('~') {
            rest.starts_with('/')
        } else if declared.starts_with('$') {
            split_variable(declared).is_some()
        } else {
            declared.starts_with('/') || has_drive(declared)
        };
        if !anchored {
            return Err(spec.refuse(
                "grant.bad_syntax",
                "a path must be absolute, or start with ~/ or with a variable such as $NAME/ in capitals",
            ));
        }
        Ok(spec)
    }

    /// What the grant allows.
    pub fn access(&self) -> GrantAccess {
        self.access
    }

    /// The path as written. It is for output only.
    pub fn declared(&self) -> &str {
        &self.declared
    }

    /// The environment variable that the path starts with.
    pub fn variable(&self) -> Option<&str> {
        split_variable(&self.declared).map(|(name, _)| name)
    }

    fn refuse(&self, code: &str, why: impl std::fmt::Display) -> Error {
        Error::operational(
            code,
            format!("{} path {:?}: {why}", self.access.as_str(), self.declared),
        )
    }

    /// The absolute path this text means on this machine.
    fn expand(&self, ctx: &GrantContext<'_>) -> Result<PathBuf> {
        let bad = |why| self.refuse("grant.bad_syntax", why);
        let path = if let Some(rest) = self.declared.strip_prefix("~/") {
            check_separators(rest).map_err(bad)?;
            let home = ctx.tilde_home.ok_or_else(|| {
                self.refuse("grant.home_unset", "there is no usable home directory")
            })?;
            home.join(rest)
        } else if let Some((name, rest)) = split_variable(&self.declared) {
            let value = (ctx.env)(name)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    self.refuse(
                        "grant.unset_var",
                        format!("the variable {name} is not set in the environment of xqua"),
                    )
                })?;
            let value = value.into_string().map_err(|_| {
                self.refuse(
                    "grant.non_utf8",
                    format!("the value of {name} is not UTF-8"),
                )
            })?;
            let text = format!("{value}{rest}");
            check_text(&text)
                .and_then(|()| check_absolute(&text))
                .map_err(|why| bad_value(self, name, why))?;
            PathBuf::from(text)
        } else {
            check_absolute(&self.declared).map_err(bad)?;
            PathBuf::from(&self.declared)
        };
        if path.to_str().is_none() {
            return Err(self.refuse("grant.non_utf8", "the path is not UTF-8"));
        }
        Ok(path.components().collect())
    }
}

fn bad_value(spec: &GrantSpec, name: &str, why: &str) -> Error {
    spec.refuse("grant.bad_syntax", format!("the value of {name}: {why}"))
}

fn check_text(text: &str) -> std::result::Result<(), &'static str> {
    if text.is_empty() {
        Err("a path must not be empty")
    } else if text.chars().any(char::is_control) {
        Err("control characters are not allowed")
    } else if text.contains(['*', '?', '[']) {
        Err("wildcards are not allowed")
    } else if text.contains("{{") {
        Err("templates are not allowed")
    } else if text
        .split(['/', '\\'])
        .any(|part| part == "." || part == "..")
    {
        Err("the components . and .. are not allowed")
    } else {
        Ok(())
    }
}

/// `X:\` or `X:/` at the start.
fn has_drive(text: &str) -> bool {
    matches!(text.as_bytes(), [drive, b':', b'/' | b'\\', ..] if drive.is_ascii_alphabetic())
}

/// Whether `text` is an absolute path in the form of this OS.
fn check_absolute(text: &str) -> std::result::Result<(), &'static str> {
    let rest = if cfg!(windows) {
        if !has_drive(text) {
            return Err("a path must start with a drive, such as C:\\");
        }
        &text[2..]
    } else {
        if !text.starts_with('/') {
            return Err("a path must start with /");
        }
        text
    };
    check_separators(rest)
}

fn check_separators(rest: &str) -> std::result::Result<(), &'static str> {
    if cfg!(windows) && rest.contains(':') {
        Err("a colon is allowed only after the drive letter")
    } else if !cfg!(windows) && rest.contains('\\') {
        Err("a backslash is not allowed")
    } else {
        Ok(())
    }
}

/// The variable name and the rest of `$NAME...` or `${NAME}...`, when the
/// variable is the whole first component.
fn split_variable(text: &str) -> Option<(&str, &str)> {
    let end = text.find(['/', '\\']).unwrap_or(text.len());
    let (first, rest) = text.split_at(end);
    let name = first.strip_prefix('$')?;
    let name = match name.strip_prefix('{') {
        Some(braced) => braced.strip_suffix('}')?,
        None => name,
    };
    let valid = !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'0'..=b'9' | b'_'));
    valid.then_some((name, rest))
}

/// What grants are checked against.
pub struct GrantContext<'a> {
    /// The directory that `~/` means.
    pub tilde_home: Option<&'a Path>,
    /// Every home directory of a user. See [`user_homes`].
    pub user_homes: &'a [PathBuf],
    /// The xqua homes to protect. Must not be empty.
    pub xqua_homes: &'a [PathBuf],
    /// The roots of the workspace. Must not be empty.
    pub workspace_roots: &'a [PathBuf],
    /// Git directories that the workspace roots use.
    pub git_common_dirs: &'a [PathBuf],
    /// The directories on the caller's `PATH`.
    pub path_dirs: &'a [PathBuf],
    /// The environment of the user who runs xqua.
    pub env: &'a dyn Fn(&str) -> Option<OsString>,
}

/// Home directories to protect.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UserHomes {
    /// The canonical directory that `~/` means, if there is one.
    pub tilde: Option<PathBuf>,
    /// Every home directory that is known.
    pub all: Vec<PathBuf>,
}

/// The home directories of the user: from the environment, on Unix also from the
/// user database, and under WSL those on the Windows drives.
pub fn user_homes(fs: &dyn Fs, env: &dyn Fn(&str) -> Option<OsString>) -> Result<UserHomes> {
    let mut homes = UserHomes::default();
    let usual = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    for name in ["HOME", "USERPROFILE"] {
        let Some(raw) = env(name).map(PathBuf::from).filter(|dir| dir.is_absolute()) else {
            continue;
        };
        let canonical = fs.canonicalize(&raw).ok();
        if name == usual {
            homes.tilde.clone_from(&canonical);
        }
        homes.all.push(canonical.unwrap_or(raw));
    }
    #[cfg(unix)]
    homes.all.extend(crate::sys::passwd_home());
    #[cfg(target_os = "linux")]
    for drive in 'a'..='z' {
        let users = PathBuf::from(format!("/mnt/{drive}/Users"));
        match fs.file_stat(&users) {
            Ok(Some(stat)) if stat.is_dir => {}
            Ok(_) => continue,
            Err(error) => return Err(unreadable(&users, &error)),
        }
        for entry in fs.read_dir(&users).map_err(|e| unreadable(&users, &e))? {
            let dir = users.join(&entry.name);
            if entry.is_dir && !fs.is_symlink(&dir).unwrap_or(false) {
                homes.all.push(dir);
            }
        }
    }
    homes.all.dedup();
    Ok(homes)
}

fn unreadable(path: &Path, error: &io::Error) -> Error {
    Error::operational(
        "grant.unverifiable",
        format!(
            "cannot check path grants against {}: {error}",
            path.display()
        ),
    )
}

/// One checked grant.
#[derive(Debug)]
pub struct PathGrant {
    access: GrantAccess,
    declared: String,
    path: PathBuf,
    place: Place,
}

/// Checked grants of one command. Only [`PathGrants::resolve`] makes them.
#[derive(Debug)]
pub struct PathGrants {
    entries: Vec<PathGrant>,
}

/// Paths that the user allows a repository to ask for, checked like grants.
#[derive(Debug)]
pub struct ConsentedPaths {
    entries: Vec<PathGrant>,
}

impl ConsentedPaths {
    /// Check the paths that the user listed for one workspace.
    pub fn resolve(fs: &dyn Fs, specs: &[GrantSpec], ctx: &GrantContext<'_>) -> Result<Self> {
        let entries = resolve_entries(fs, specs, ctx)?;
        Ok(Self { entries })
    }

    fn allow(&self, grant: &PathGrant) -> bool {
        self.entries.iter().any(|listed| {
            (listed.access == GrantAccess::ReadWrite || grant.access == GrantAccess::ReadOnly)
                && grant.place.chain.contains(listed.place.id())
        })
    }
}

impl PathGrants {
    /// Check `specs` against the live file system. `Ok(None)` when there are none.
    pub fn resolve(
        fs: &dyn Fs,
        specs: &[GrantSpec],
        ctx: &GrantContext<'_>,
    ) -> Result<Option<Self>> {
        let marked = std::env::var_os(IN_ACTION_ENV).is_some();
        Self::resolve_with(fs, specs, ctx, marked)
    }

    fn resolve_with(
        fs: &dyn Fs,
        specs: &[GrantSpec],
        ctx: &GrantContext<'_>,
        marked: bool,
    ) -> Result<Option<Self>> {
        if specs.is_empty() {
            return Ok(None);
        }
        if marked {
            return Err(Error::operational(
                "grant.nested_action",
                "path grants are not available inside a cached xqua action; set cache = false on the outer task",
            ));
        }
        if specs.len() > MAX_GRANTS {
            return Err(Error::operational(
                "grant.bad_syntax",
                format!("a command can have at most {MAX_GRANTS} path grants"),
            ));
        }
        let entries = resolve_entries(fs, specs, ctx)?;
        for (index, grant) in entries.iter().enumerate() {
            for (other_index, other) in entries.iter().enumerate() {
                let same = grant.place.id() == other.place.id();
                let hidden = grant.access == GrantAccess::ReadOnly
                    && other.access == GrantAccess::ReadWrite
                    && !grant.place.below(&other.place).is_empty();
                if other_index != index && (same || hidden) {
                    return Err(Error::operational(
                        "grant.conflict",
                        format!(
                            "the grants {:?} and {:?} name the same path, or the read-only one lies inside the writable one",
                            grant.declared, other.declared
                        ),
                    ));
                }
            }
        }
        Ok(Some(Self { entries }))
    }

    /// The access, the text as written, and the resolved path of each grant. It is
    /// for output only.
    pub fn report(&self) -> Vec<(GrantAccess, String, String)> {
        self.entries
            .iter()
            .map(|grant| {
                (
                    grant.access,
                    grant.declared.clone(),
                    grant.path.to_string_lossy().into_owned(),
                )
            })
            .collect()
    }

    /// The access, text, and path of every grant that `consent` does not allow.
    pub fn outside(&self, consent: &ConsentedPaths) -> Vec<(GrantAccess, String, String)> {
        self.entries
            .iter()
            .zip(self.report())
            .filter(|(grant, _)| !consent.allow(grant))
            .map(|(_, entry)| entry)
            .collect()
    }

    /// Whether each grant is writable, with the descriptor that was checked.
    #[cfg(target_os = "linux")]
    pub(crate) fn descriptors(&self) -> impl Iterator<Item = (bool, std::os::fd::BorrowedFd<'_>)> {
        use std::os::fd::AsFd;
        self.entries.iter().map(|grant| {
            let fd = grant
                .place
                .fd
                .as_ref()
                .expect("a grant keeps its file open");
            (grant.access == GrantAccess::ReadWrite, fd.as_fd())
        })
    }

    /// Whether each grant is writable and a directory, with its checked path.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn paths(&self) -> impl Iterator<Item = (bool, bool, &Path)> {
        self.entries.iter().map(|grant| {
            let writable = grant.access == GrantAccess::ReadWrite;
            (writable, grant.place.is_dir, grant.path.as_path())
        })
    }

    /// Check that every path still leads to the file it led to. Linux needs no such
    /// check, because its rules are made from descriptors.
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    pub(crate) fn recheck(&self) -> io::Result<()> {
        for grant in &self.entries {
            let same = walk(&crate::RealFs, &grant.path)
                .is_ok_and(|place| place.chain == grant.place.chain);
            if !same {
                return Err(io::Error::other(format!(
                    "grant.changed: {:?} was replaced after it was checked",
                    grant.declared
                )));
            }
        }
        Ok(())
    }
}

/// Device and inode, or volume and file index.
type Identity = (u64, u64);

/// An existing path without links, as the file system sees it.
#[derive(Debug)]
struct Place {
    /// Identity of the root and of every component below it.
    chain: Vec<Identity>,
    /// The components below the root.
    names: Vec<String>,
    is_dir: bool,
    is_file: bool,
    links: u64,
    /// Where the path lies in its file system. `None` where mounts are not read.
    coord: Option<Coord>,
    /// Always there for a grant.
    #[cfg(target_os = "linux")]
    fd: Option<std::fs::File>,
}

impl Place {
    fn id(&self) -> &Identity {
        self.chain.last().expect("a path has a root")
    }

    /// The components from `outer` down to this path, once for each way in which
    /// it lies in `outer`. Empty when it lies outside.
    fn below(&self, outer: &Place) -> Vec<Inside> {
        let mut found: Vec<Inside> = self
            .chain
            .iter()
            .enumerate()
            .filter(|(_, id)| *id == outer.id())
            .map(|(index, _)| Inside {
                names: self.names[index..].to_vec(),
                alias: false,
            })
            .collect();
        if let (Some(own), Some(other)) = (&self.coord, &outer.coord)
            && own.dev == other.dev
            && let Ok(rest) = own.path.strip_prefix(&other.path)
        {
            let names: Vec<String> = rest
                .iter()
                .map(|name| name.to_string_lossy().into_owned())
                .collect();
            if found.iter().all(|inside| inside.names != names) {
                found.push(Inside { names, alias: true });
            }
        }
        found
    }
}

/// How a path lies inside another one.
#[derive(Debug, PartialEq, Eq)]
struct Inside {
    names: Vec<String>,
    /// Only the mount table shows it.
    alias: bool,
}

enum WalkError {
    Missing,
    Link,
    Io(io::Error),
}

impl From<io::Error> for WalkError {
    fn from(error: io::Error) -> Self {
        if is_missing(&error) {
            Self::Missing
        } else {
            Self::Io(error)
        }
    }
}

fn is_missing(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

fn names_of(path: &Path) -> impl Iterator<Item = &OsStr> {
    path.components().filter_map(|part| match part {
        Component::Normal(name) => Some(name),
        _ => None,
    })
}

/// Open every component of `path` in turn, without following any link.
#[cfg(target_os = "linux")]
fn walk(_fs: &dyn Fs, path: &Path) -> std::result::Result<Place, WalkError> {
    use std::os::unix::fs::MetadataExt;
    let mut fd = crate::sys::open_component(None, OsStr::new("/"))?;
    let mut meta = fd.metadata()?;
    let mut chain = vec![(meta.dev(), meta.ino())];
    let mut names = Vec::new();
    for name in names_of(path) {
        fd = crate::sys::open_component(Some(&fd), name)?;
        meta = fd.metadata()?;
        if meta.file_type().is_symlink() {
            return Err(WalkError::Link);
        }
        chain.push((meta.dev(), meta.ino()));
        names.push(name.to_string_lossy().into_owned());
    }
    Ok(Place {
        chain,
        names,
        is_dir: meta.is_dir(),
        is_file: meta.is_file(),
        links: meta.nlink(),
        coord: None,
        fd: Some(fd),
    })
}

/// Look at every component of `path` in turn, without following any link.
#[cfg(not(target_os = "linux"))]
fn walk(fs: &dyn Fs, path: &Path) -> std::result::Result<Place, WalkError> {
    let mut chain = Vec::new();
    let mut names = Vec::new();
    let mut walked = PathBuf::new();
    let mut is_dir = false;
    for part in path.components() {
        walked.push(part);
        if matches!(part, Component::Prefix(_)) {
            continue;
        }
        let stat = fs.file_stat(&walked)?.ok_or(WalkError::Missing)?;
        if stat.is_symlink {
            return Err(WalkError::Link);
        }
        if stat.ino == 0 {
            return Err(WalkError::Io(io::Error::other("the file has no identity")));
        }
        chain.push((stat.dev, stat.ino));
        if let Component::Normal(name) = part {
            names.push(name.to_string_lossy().into_owned());
        }
        is_dir = stat.is_dir;
    }
    if chain.is_empty() {
        return Err(WalkError::Missing);
    }
    Ok(Place {
        chain,
        names,
        is_dir,
        is_file: !is_dir && fs.is_regular_file(path)?,
        links: crate::file_nlink(path)?.unwrap_or(0),
        coord: None,
    })
}

/// The mount table, where grants are compared with it.
struct Mounts {
    #[cfg(target_os = "linux")]
    table: crate::fskind::MountTable,
}

impl Mounts {
    #[cfg(target_os = "linux")]
    fn read() -> io::Result<Self> {
        let text = std::fs::read_to_string("/proc/self/mountinfo")?;
        crate::fskind::MountTable::parse(&text)
            .map(|table| Self { table })
            .ok_or_else(|| io::Error::other("the mount table is malformed"))
    }

    #[cfg(not(target_os = "linux"))]
    fn read() -> io::Result<Self> {
        Ok(Self {})
    }

    /// Fill in where `place` lies in its file system.
    #[cfg(target_os = "linux")]
    fn locate(&self, place: &mut Place) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        let fd = place.fd.as_ref().map(AsRawFd::as_raw_fd);
        let fd = fd.ok_or_else(|| io::Error::other("the path is not open"))?;
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}"))?;
        let path: PathBuf = std::iter::once("/")
            .chain(place.names.iter().map(String::as_str))
            .collect();
        place.coord = info
            .lines()
            .find_map(|line| line.strip_prefix("mnt_id:"))
            .and_then(|id| id.trim().parse().ok())
            .and_then(|id| self.table.coord(id, &path));
        if place.coord.is_none() {
            return Err(io::Error::other("the mount of the path is unknown"));
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn locate(&self, _place: &mut Place) -> io::Result<()> {
        Ok(())
    }

    /// Whether another file system is mounted inside `place`.
    fn nested(&self, place: &Place) -> io::Result<bool> {
        #[cfg(target_os = "linux")]
        if let Some(coord) = &place.coord {
            return self
                .table
                .mounted_inside(coord)
                .ok_or_else(|| io::Error::other("the mount table is incomplete"));
        }
        let _ = place;
        Ok(false)
    }
}

/// A path that grants must stay away from. It need not exist.
struct Protected {
    /// The path, or its deepest ancestor that exists.
    place: Place,
    /// Where `place` is, for messages.
    path: PathBuf,
    exists: bool,
}

impl Protected {
    /// Find `path`. A link on the way that leads nowhere yet gives its target too.
    fn find(fs: &dyn Fs, mounts: &Mounts, path: &Path) -> io::Result<Vec<Self>> {
        let mut found = Vec::new();
        let mut next = Some(path.to_path_buf());
        for _ in 0..8 {
            let Some(path) = next.take() else { break };
            for (depth, dir) in path.ancestors().enumerate() {
                let canonical = match fs.canonicalize(dir) {
                    Ok(canonical) => canonical,
                    Err(error) if is_missing(&error) => {
                        if fs.is_symlink(dir).unwrap_or(false)
                            && let Some(parent) = dir.parent()
                        {
                            next = fs.read_link(dir).ok().map(|target| parent.join(target));
                        }
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                let mut place = walk(fs, &canonical).map_err(|error| match error {
                    WalkError::Io(error) => error,
                    WalkError::Missing | WalkError::Link => {
                        io::Error::other("the path changed while it was checked")
                    }
                })?;
                mounts.locate(&mut place)?;
                // Only grants need the descriptor, and there are many of these.
                #[cfg(target_os = "linux")]
                {
                    place.fd = None;
                }
                found.push(Self {
                    place,
                    path: canonical,
                    exists: depth == 0,
                });
                break;
            }
        }
        if found.is_empty() {
            return Err(io::Error::from(io::ErrorKind::NotFound));
        }
        Ok(found)
    }

    /// How `path` lies in this protected path.
    fn holds(&self, path: &Place) -> Vec<Inside> {
        if self.exists {
            path.below(&self.place)
        } else {
            Vec::new()
        }
    }

    /// Whether this protected path lies at or below `path`, and whether only the
    /// mount table shows it.
    fn is_below(&self, path: &Place) -> Option<bool> {
        let ways = self.place.below(path);
        (!ways.is_empty()).then(|| ways.iter().all(|way| way.alias))
    }

    /// Whether the two overlap, and whether only the mount table shows it.
    fn overlaps(&self, path: &Place) -> Option<bool> {
        let ways = self.holds(path);
        if ways.is_empty() {
            self.is_below(path)
        } else {
            Some(ways.iter().all(|way| way.alias) && self.is_below(path).unwrap_or(true))
        }
    }
}

#[cfg(unix)]
use crate::sys::owned_by_user;

/// Owners are not looked up on this system. Then no directory is skipped.
#[cfg(not(unix))]
fn owned_by_user(_path: &Path) -> io::Result<bool> {
    Ok(true)
}

/// Whether `file` holds the number of a home layout. An error means that it cannot be
/// read.
fn holds_layout_version(fs: &dyn Fs, file: &Path) -> io::Result<bool> {
    let file = match fs.canonicalize(file) {
        Ok(file) => file,
        Err(error) if is_missing(&error) => return Ok(false),
        Err(error) => return Err(error),
    };
    if !fs.is_regular_file(&file)? {
        return Ok(false);
    }
    let mut text = Vec::new();
    fs.open_read(&file)?.take(64).read_to_end(&mut text)?;
    Ok(String::from_utf8_lossy(&text).trim().parse::<u32>().is_ok())
}

/// Whether `path` lies at or below one of `roots`. An error means that it cannot be
/// decided.
pub fn path_lies_inside(fs: &dyn Fs, path: &Path, roots: &[PathBuf]) -> Result<bool> {
    let check = || -> io::Result<bool> {
        let mounts = Mounts::read()?;
        let inner = Protected::find(fs, &mounts, path)?;
        for root in roots {
            for root in Protected::find(fs, &mounts, root)? {
                if inner.iter().any(|path| !root.holds(&path.place).is_empty()) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    };
    check().map_err(|error| unreadable(path, &error))
}

/// Everything a grant is compared with, looked up once.
struct Rules {
    mounts: Mounts,
    user_homes: Vec<Protected>,
    xqua_homes: Vec<Protected>,
    workspace: Vec<Protected>,
    git: Vec<Protected>,
    stores: Vec<Protected>,
    /// Tool directories that a variable moved, with their usual path below a home.
    moved: Vec<(&'static [&'static str], Protected)>,
    system: Vec<Protected>,
    /// Only filled when a grant is writable.
    system_rw: Vec<Protected>,
    programs: Vec<Protected>,
}

/// System locations that are never granted.
const SYSTEM: &[&str] = if cfg!(windows) {
    &[]
} else if cfg!(target_os = "macos") {
    &[
        "/proc",
        "/sys",
        "/dev",
        "/run",
        "/boot",
        "/root",
        "/System/Volumes",
        "/Library/Keychains",
    ]
} else {
    &["/proc", "/sys", "/dev", "/run", "/boot", "/root"]
};

/// System locations that are never granted with write access.
const SYSTEM_RW: &[&str] = if cfg!(windows) {
    &[]
} else if cfg!(target_os = "macos") {
    &[
        "/usr",
        "/bin",
        "/sbin",
        "/etc",
        "/System",
        "/Library",
        "/Applications",
        "/private/var/db",
        "/opt/homebrew",
    ]
} else {
    &[
        "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc",
    ]
};

const SYSTEM_RW_VARIABLES: [&str; 4] = [
    "SystemRoot",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramData",
];

/// Variables that move a store of credentials.
const STORE_VARIABLES: [&str; 6] = [
    "GNUPGHOME",
    "DOCKER_CONFIG",
    "XDG_CONFIG_HOME",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_CONFIG_FILE",
    "KUBECONFIG",
];

/// Variables that move a directory of which only some children may be granted.
const MOVED_VARIABLES: [(&str, &[&str]); 4] = [
    ("CARGO_HOME", &[".cargo"]),
    ("RUSTUP_HOME", &[".rustup"]),
    ("NVM_DIR", &[".nvm"]),
    ("XDG_DATA_HOME", &[".local", "share"]),
];

impl Rules {
    fn read(fs: &dyn Fs, ctx: &GrantContext<'_>, writable: bool) -> Result<Self> {
        let mounts = Mounts::read()
            .map_err(|error| unreadable(Path::new("/proc/self/mountinfo"), &error))?;
        let find = |paths: &[PathBuf]| -> Result<Vec<Protected>> {
            let mut found = Vec::new();
            for path in paths {
                found.extend(
                    Protected::find(fs, &mounts, path).map_err(|error| unreadable(path, &error))?,
                );
            }
            Ok(found)
        };
        let fixed = |paths: &[&str]| paths.iter().map(PathBuf::from).collect::<Vec<_>>();
        let variable = |name: &str| -> Result<Vec<PathBuf>> {
            let Some(value) = (ctx.env)(name).filter(|value| !value.is_empty()) else {
                return Ok(Vec::new());
            };
            let paths: Vec<PathBuf> = if name == "KUBECONFIG" {
                std::env::split_paths(&value)
                    .filter(|path| !path.as_os_str().is_empty())
                    .collect()
            } else {
                vec![PathBuf::from(value)]
            };
            if paths
                .iter()
                .any(|path| !path.is_absolute() || path.to_str().is_none())
            {
                return Err(Error::operational(
                    "grant.credentials",
                    format!("path grants need an absolute UTF-8 path in {name}, or {name} unset"),
                ));
            }
            Ok(paths)
        };
        let mut stores = Vec::new();
        for name in STORE_VARIABLES {
            stores.extend(find(&variable(name)?)?);
        }
        let mut moved = Vec::new();
        for (name, usual) in MOVED_VARIABLES {
            moved.extend(
                find(&variable(name)?)?
                    .into_iter()
                    .map(|path| (usual, path)),
            );
        }
        let mut system_rw = Vec::new();
        let mut programs = Vec::new();
        if writable {
            system_rw = find(&fixed(SYSTEM_RW))?;
            if cfg!(windows) {
                for name in SYSTEM_RW_VARIABLES {
                    let dir = (ctx.env)(name).map(PathBuf::from);
                    system_rw.extend(find(&Vec::from_iter(dir.filter(|dir| dir.is_absolute())))?);
                }
            }
            for dir in ctx.path_dirs.iter().filter(|dir| dir.is_absolute()) {
                match Protected::find(fs, &mounts, dir) {
                    Ok(found) => programs.extend(found),
                    // The user cannot run a program there either.
                    Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {}
                    // A drive that does not exist.
                    Err(error) if is_missing(&error) => {}
                    Err(error) => return Err(unreadable(dir, &error)),
                }
            }
        }
        Ok(Self {
            user_homes: find(ctx.user_homes)?,
            xqua_homes: find(ctx.xqua_homes)?,
            workspace: find(ctx.workspace_roots)?,
            git: find(ctx.git_common_dirs)?,
            stores,
            moved,
            system: find(&system_paths(ctx.user_homes))?,
            system_rw,
            programs,
            mounts,
        })
    }

    /// Refuse `place` unless every rule allows it.
    fn check(&self, fs: &dyn Fs, spec: &GrantSpec, path: &Path, place: &Place) -> Result<()> {
        let writable = spec.access == GrantAccess::ReadWrite;
        let refuse = |code: &str, alias: bool, why: &str| {
            if alias {
                spec.refuse("grant.mount_alias", format!("a mount leads there: {why}"))
            } else {
                spec.refuse(code, why)
            }
        };
        let away_from = |all: &[Protected], code: &str, why: &str| match all
            .iter()
            .find_map(|protected| Some((protected, protected.overlaps(place)?)))
        {
            Some((protected, alias)) => {
                let why = format!("{why} (it overlaps {})", protected.path.display());
                Err(refuse(code, alias, &why))
            }
            None => Ok(()),
        };

        if is_top_level(&place.names, cfg!(target_os = "macos")) {
            return Err(spec.refuse(
                "grant.too_broad",
                "the root of a file system and the directories directly in it are never granted",
            ));
        }
        if let Some((home, alias)) = self
            .user_homes
            .iter()
            .find_map(|home| Some((home, home.is_below(place)?)))
        {
            let why = format!(
                "a home directory and its parents are never granted (it contains {})",
                home.path.display()
            );
            return Err(refuse("grant.too_broad", alias, &why));
        }
        away_from(
            &self.xqua_homes,
            "grant.xqua_home",
            "an xqua home, its contents, and its parents are never granted",
        )?;
        away_from(
            &self.system,
            "grant.system_path",
            "this system location is never granted",
        )?;
        away_from(
            &self.workspace,
            "grant.workspace_overlap",
            "the workspace is writable already, so a grant must lie outside it and must not contain it",
        )?;
        self.check_git(fs, spec, path, place)?;
        away_from(
            &self.stores,
            "grant.credentials",
            "a variable names this location as a store of settings or credentials",
        )?;
        for home in &self.user_homes {
            for way in home.holds(place) {
                check_in_home(spec, &way.names, place.is_file)
                    .map_err(|(code, why)| refuse(code, way.alias, why))?;
            }
        }
        for (usual, dir) in &self.moved {
            if let Some(alias) = dir.is_below(place) {
                return Err(refuse("grant.credentials", alias, NOT_LISTED));
            }
            for way in dir.holds(place) {
                let names: Vec<String> = usual
                    .iter()
                    .map(|name| (*name).to_string())
                    .chain(way.names)
                    .collect();
                check_in_home(spec, &names, place.is_file)
                    .map_err(|(code, why)| refuse(code, way.alias, why))?;
            }
        }
        if writable {
            away_from(
                &self.system_rw,
                "grant.system_path",
                "this system location is never granted with write access",
            )?;
            away_from(
                &self.programs,
                "grant.rw_executable",
                "write access must not cover a directory on PATH",
            )?;
        }
        self.check_foreign_homes(fs, spec, path, place)?;
        match self.mounts.nested(place) {
            Ok(false) => Ok(()),
            Ok(true) => Err(spec.refuse(
                "grant.mount_alias",
                "another file system is mounted at or inside this path",
            )),
            Err(error) => Err(spec.refuse("grant.mount_alias", error)),
        }
    }

    /// Whether `path` could be granted as it is.
    fn allow(&self, fs: &dyn Fs, spec: &GrantSpec, path: &Path) -> bool {
        walk(fs, path).is_ok_and(|mut place| {
            self.mounts.locate(&mut place).is_ok() && self.check(fs, spec, path, &place).is_ok()
        })
    }

    fn check_git(&self, fs: &dyn Fs, spec: &GrantSpec, path: &Path, place: &Place) -> Result<()> {
        let is_git = |name: &str| name.eq_ignore_ascii_case(".git");
        let aliased = place.coord.as_ref().is_some_and(|coord| {
            names_of(&coord.path).any(|name| name.to_str().is_some_and(is_git))
        });
        let exists = |name: &str| !matches!(fs.file_stat(&path.join(name)), Ok(None));
        let repository = spec.access == GrantAccess::ReadWrite
            && place.is_dir
            && (exists(".git") || (exists("HEAD") && exists("objects") && exists("refs")));
        if aliased
            || repository
            || place.names.iter().any(|name| is_git(name))
            || self.git.iter().any(|dir| dir.overlaps(place).is_some())
        {
            return Err(spec.refuse(
                "grant.git_internals",
                "git directories are never granted, and a repository is never granted with write access",
            ));
        }
        Ok(())
    }

    /// Refuse a path at, below, or directly above an xqua home that is not in use.
    fn check_foreign_homes(
        &self,
        fs: &dyn Fs,
        spec: &GrantSpec,
        path: &Path,
        place: &Place,
    ) -> Result<()> {
        let holds_home = |dir: &Path| -> io::Result<bool> {
            Ok(fs.file_stat(&dir.join("config.toml"))?.is_some()
                && holds_layout_version(fs, &dir.join("version"))?)
        };
        // Whoever cannot look into a directory of another user cannot use it through
        // the grant either.
        let is_closed = |dir: &Path| -> io::Result<bool> {
            match fs.file_stat(&dir.join("version")) {
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                    Ok(!owned_by_user(dir)?)
                }
                _ => Ok(false),
            }
        };
        let search = || -> io::Result<bool> {
            for dir in path.ancestors() {
                if holds_home(dir)? {
                    return Ok(true);
                }
            }
            if place.is_dir {
                for entry in fs.read_dir(path)? {
                    let child = path.join(&entry.name);
                    if entry.is_dir && !is_closed(&child)? && holds_home(&child)? {
                        return Ok(true);
                    }
                }
            }
            Ok(false)
        };
        match search() {
            Ok(false) => Ok(()),
            Ok(true) => Err(spec.refuse(
                "grant.xqua_home",
                "a directory with config.toml and a number in the file version counts as an xqua home, which is never granted",
            )),
            Err(error) => Err(spec.refuse("grant.unverifiable", error)),
        }
    }
}

/// Whether `names` is the root or directly in it. On macOS `/tmp`, `/var`, and `/etc`
/// are links into `/private`.
fn is_top_level(names: &[String], macos: bool) -> bool {
    let top = usize::from(
        macos
            && names
                .first()
                .is_some_and(|name| name.eq_ignore_ascii_case("private")),
    );
    names.len() < 2 + top
}

/// The system locations that are never granted. The home of the user who runs xqua
/// can be `/root`; then the rules for homes protect it.
fn system_paths(user_homes: &[PathBuf]) -> Vec<PathBuf> {
    let root = Path::new("/root");
    let is_home = user_homes.iter().any(|home| home == root);
    SYSTEM
        .iter()
        .map(PathBuf::from)
        .filter(|path| !(is_home && path == root))
        .collect()
}

const NOT_LISTED: &str = "hidden directories and application data in a home directory can hold credentials; only caches and a few tool directories are allowed";
const RUNS_ELSEWHERE: &str =
    "programs outside the sandbox use this location, so it can only be granted read-only";

/// A location in a home directory that may be granted although hidden directories
/// are refused.
struct Row {
    dir: &'static [&'static str],
    /// `None`: `dir` itself and everything in it. Otherwise only children of `dir`,
    /// except these. A trailing `*` stands for any text.
    children_except: Option<&'static [&'static str]>,
    /// The component that must follow the child.
    then: Option<&'static str>,
    writable: bool,
}

const ROWS: &[Row] = &[
    Row {
        dir: &[".cache"],
        children_except: Some(&[
            "google-chrome",
            "chromium",
            "mozilla",
            "BraveSoftware",
            "microsoft-edge",
        ]),
        then: None,
        writable: true,
    },
    Row {
        dir: &[".cargo", "registry"],
        children_except: None,
        then: None,
        writable: false,
    },
    Row {
        dir: &[".cargo", "git"],
        children_except: None,
        then: None,
        writable: false,
    },
    Row {
        dir: &[".rustup", "toolchains"],
        children_except: None,
        then: None,
        writable: false,
    },
    Row {
        dir: &[".nvm", "versions"],
        children_except: None,
        then: None,
        writable: false,
    },
    Row {
        dir: &[".local", "share"],
        children_except: Some(&[
            "keyring", "keyrings", "kwalletd", "pass", "gopass", "flatpak",
        ]),
        then: None,
        writable: false,
    },
];

#[cfg(target_os = "macos")]
const OS_ROWS: &[Row] = &[
    Row {
        dir: &["Library", "Caches"],
        children_except: Some(&[
            "Google",
            "Firefox",
            "Mozilla",
            "BraveSoftware",
            "com.apple.*",
        ]),
        then: None,
        writable: true,
    },
    Row {
        dir: &["Library", "Android", "sdk"],
        children_except: None,
        then: None,
        writable: false,
    },
    Row {
        dir: &["Library", "Developer", "Toolchains"],
        children_except: None,
        then: None,
        writable: false,
    },
];

#[cfg(windows)]
const OS_ROWS: &[Row] = &[
    Row {
        dir: &["AppData", "Local", "Android", "Sdk"],
        children_except: None,
        then: None,
        writable: false,
    },
    Row {
        dir: &["AppData", "Local", "Programs"],
        children_except: Some(&[]),
        then: None,
        writable: false,
    },
    Row {
        dir: &["AppData", "Local"],
        children_except: Some(&[
            "Microsoft",
            "Google",
            "Mozilla",
            "Packages",
            "BraveSoftware",
        ]),
        then: Some("cache"),
        writable: true,
    },
];

#[cfg(not(any(target_os = "macos", windows)))]
const OS_ROWS: &[Row] = &[];

/// Check a path in a home directory. `names` are its components below the home.
fn check_in_home(
    spec: &GrantSpec,
    names: &[String],
    is_file: bool,
) -> std::result::Result<(), (&'static str, &'static str)> {
    let writable = spec.access == GrantAccess::ReadWrite;
    let Some(first) = names.first() else {
        return Err(("grant.too_broad", "a home directory is never granted"));
    };
    let sheltered = first.starts_with('.')
        || ["Library", "AppData", "snap"]
            .iter()
            .any(|name| first.eq_ignore_ascii_case(name));
    if !sheltered {
        if writable && is_file && names.len() == 1 {
            return Err((
                "grant.rw_executable",
                "a file directly in a home directory can only be granted read-only",
            ));
        }
        return Ok(());
    }
    // Only these systems usually ignore case in file names.
    let ignore_case = cfg!(any(target_os = "macos", windows));
    let same = |a: &str, b: &str| a == b || (ignore_case && a.eq_ignore_ascii_case(b));
    let listed = |row: &&Row| {
        if names.len() < row.dir.len() || !row.dir.iter().zip(names).all(|(a, b)| same(a, b)) {
            return false;
        }
        let mut rest = names[row.dir.len()..].iter();
        let child_allowed = row.children_except.is_none_or(|except| {
            rest.next().is_some_and(|child| {
                let child = child.to_ascii_lowercase();
                !except.iter().any(|name| {
                    let name = name.to_ascii_lowercase();
                    match name.strip_suffix('*') {
                        Some(prefix) => child.starts_with(prefix),
                        None => child == name,
                    }
                })
            })
        });
        child_allowed
            && row.then.is_none_or(|name| {
                rest.next()
                    .is_some_and(|next| next.eq_ignore_ascii_case(name))
            })
    };
    match ROWS.iter().chain(OS_ROWS).find(listed) {
        None => Err(("grant.credentials", NOT_LISTED)),
        Some(row) if writable && !row.writable => Err(("grant.rw_executable", RUNS_ELSEWHERE)),
        Some(_) => Ok(()),
    }
}

fn resolve_entries(
    fs: &dyn Fs,
    specs: &[GrantSpec],
    ctx: &GrantContext<'_>,
) -> Result<Vec<PathGrant>> {
    if ctx.xqua_homes.is_empty() {
        return Err(Error::invariant(
            "grant.no_xqua_home",
            "path grants need the xqua homes to protect",
        ));
    }
    if ctx.workspace_roots.is_empty() {
        return Err(Error::invariant(
            "grant.no_workspace",
            "path grants need the workspace roots to protect",
        ));
    }
    if specs.is_empty() {
        return Ok(Vec::new());
    }
    let writable = specs
        .iter()
        .any(|spec| spec.access == GrantAccess::ReadWrite);
    // Text errors come before anything is looked up.
    let expanded = specs
        .iter()
        .map(|spec| spec.expand(ctx))
        .collect::<Result<Vec<_>>>()?;
    let rules = Rules::read(fs, ctx, writable)?;
    let mut entries = Vec::with_capacity(specs.len());
    for (spec, typed) in specs.iter().zip(expanded) {
        let (path, mut place) = open(fs, spec, &typed, &rules)?;
        rules
            .mounts
            .locate(&mut place)
            .map_err(|error| spec.refuse("grant.mount_alias", error))?;
        rules.check(fs, spec, &path, &place)?;
        entries.push(PathGrant {
            access: spec.access,
            declared: spec.declared.clone(),
            path,
            place,
        });
    }
    Ok(entries)
}

/// Walk to the path of one grant and check what is there.
fn open(fs: &dyn Fs, spec: &GrantSpec, typed: &Path, rules: &Rules) -> Result<(PathBuf, Place)> {
    let linked = |canonical: io::Result<PathBuf>| {
        // A path that would be refused too is no help.
        let hint = match canonical {
            Ok(path) if rules.allow(fs, spec, &path) => {
                format!("; the real path is {}", path.display())
            }
            _ => String::new(),
        };
        spec.refuse(
            "grant.symlink",
            format!("the path must not go through a link{hint}"),
        )
    };
    let place = walk(fs, typed).map_err(|error| match error {
        WalkError::Missing => spec.refuse(
            "grant.missing",
            format!(
                "{} does not exist; if it should be a directory, create it first",
                typed.display()
            ),
        ),
        WalkError::Link => linked(fs.canonicalize(typed)),
        WalkError::Io(error) => spec.refuse("grant.unverifiable", error),
    })?;
    // Other spellings of a name, such as short names on Windows, are refused too.
    let path = fs
        .canonicalize(typed)
        .map_err(|error| spec.refuse("grant.unverifiable", error))?;
    let same = if cfg!(any(target_os = "macos", windows)) {
        path.as_os_str().eq_ignore_ascii_case(typed.as_os_str())
    } else {
        path == typed
    };
    if !same {
        return Err(linked(Ok(path)));
    }
    if path.to_str().is_none() {
        return Err(spec.refuse("grant.non_utf8", "the path is not UTF-8"));
    }
    if !place.is_dir && !place.is_file {
        return Err(spec.refuse(
            "grant.bad_kind",
            "only directories and regular files can be granted",
        ));
    }
    if place.is_file && place.links != 1 {
        return Err(spec.refuse(
            "grant.hard_link",
            "the file has another hard link, so other names would be granted too",
        ));
    }
    Ok((path, place))
}

#[cfg(test)]
#[path = "grants_tests.rs"]
mod tests;
