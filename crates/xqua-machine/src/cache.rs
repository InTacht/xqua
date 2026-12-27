//! Caches that stay warm without being shared: one per organization and class. A job
//! gets a copy of it, and only trusted jobs of the default branch replace it.

use std::{
    ffi::OsStr,
    io,
    path::{Component, Path, PathBuf},
};

use xqua_os::{EntryKind, Error, FileMode, HeldDir, HeldEntry, Host, Result, atomic_write};

use crate::{TakenJob, Trust, config::is_org_name};

#[cfg(test)]
mod tests;

/// The folders of a home that are kept. Everything else ends with its job, above all
/// toolchains, programs, settings and the work folder.
///
/// Checkouts of cargo's git dependencies are not kept, because they can have links.
/// Cargo makes them again from `git/db` without the network. The layout version of the
/// xqua home is not kept either.
/// `ceiling: the present xqua reads every kept folder as its own layout, revisit:
/// HOME_VERSION 3`.
const KEPT: &[&str] = &[
    ".cargo/registry",
    ".cargo/git/db",
    ".xqua/build/shared",
    ".xqua/build/vendor",
    ".xqua/cas",
    ".xqua/pkgs",
    ".xqua/registry",
];

/// The classes that have caches.
const CLASSES: [Trust; 2] = [Trust::Private, Trust::Public];

/// Names the folder with the present cache.
const CURRENT: &str = "current";

/// The caches of this machine. The caller runs at most one [`Caches::promote`] and no
/// [`Caches::clone_into`] beside it for the same organization and class.
pub struct Caches {
    root: PathBuf,
}

impl Caches {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Copy the cache of `org` into the new home `home`. Without a cache nothing happens.
    pub fn clone_into(&self, host: &Host<'_>, trust: Trust, org: &str, home: &Path) -> Result<()> {
        let dir = self.dir(trust, org)?;
        let name = match host.fs.read(&dir.join(CURRENT)) {
            Ok(name) => String::from_utf8(name).ok(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(Error::from_io("machine.cache_read", error)),
        };
        let name = name.filter(|name| name.bytes().all(|b| b.is_ascii_hexdigit()));
        let name = name.filter(|name| !name.is_empty()).ok_or_else(|| {
            let message = format!("{} is damaged", dir.join(CURRENT).display());
            Error::operational("machine.cache_read", message)
        })?;
        clone_tree(&dir.join(name), home)
    }

    /// Replace the cache of `org` with the one in `home`, the home of an ended job
    /// without processes. After an error the old cache is still the present one.
    ///
    /// Only regular files of the user `owner` are copied, without setuid bits. The job
    /// could have put links to files of others there. `owner` is `None` where users have
    /// no number, and then a file with a second name is skipped too.
    ///
    /// `ceiling: the copies are not written through to the disk one by one, so a power
    /// failure right after this can damage the cache, revisit: when that happens`.
    pub fn promote(
        &self,
        host: &Host<'_>,
        trust: Trust,
        org: &str,
        home: &Path,
        owner: Option<u32>,
    ) -> Result<()> {
        let dir = self.dir(trust, org)?;
        let failed = |error| Error::from_io("machine.promote", error);
        let fs = host.fs;
        fs.create_dir_all(&dir).map_err(failed)?;
        // Jobs of others must not look into it.
        fs.set_file_mode(&self.root, 0o700).map_err(failed)?;
        let name = xqua_os::random_16_hex().map_err(failed)?;
        let new = dir.join(&name);
        let copied = fs.create_dir_all(&new).and_then(|()| {
            let (home, to) = (HeldDir::open(home)?, HeldDir::open(&new)?);
            for folder in KEPT {
                if let Some(from) = job_folder(&home, folder)? {
                    copy_job_files(&from, &make_dirs(&to, folder)?, owner, DEPTH)?;
                }
            }
            atomic_write(
                fs,
                &dir,
                &dir.join(CURRENT),
                name.as_bytes(),
                FileMode::Private,
            )
        });
        if let Err(error) = copied {
            let _ = fs.remove_dir_all(&new);
            return Err(failed(error));
        }
        // What stays here now is removed the next time.
        for entry in fs.read_dir(&dir).unwrap_or_default() {
            if entry.is_dir && entry.name != name {
                let _ = fs.remove_dir_all(&dir.join(entry.name));
            }
        }
        Ok(())
    }

    /// No home gets the present caches of `org` from now on. They are deleted by
    /// [`Caches::remove_forgotten`], because that can take long.
    pub fn forget(&self, org: &str) -> Result<()> {
        for trust in CLASSES {
            match std::fs::remove_file(self.dir(trust, org)?.join(CURRENT)) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => {
                    return Err(Error::from_io("machine.cache_forget", error));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Delete the caches that no home can get. Nothing else may use the caches meanwhile.
    pub fn remove_forgotten(&self) -> Result<()> {
        let failed = |error| Error::from_io("machine.cache_forget", error);
        for trust in CLASSES {
            let orgs = match HeldDir::open(&self.root.join(trust.name())) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                orgs => orgs.map_err(failed)?,
            };
            for org in orgs.entries().map_err(failed)? {
                let name = OsStr::new(&org.name);
                let dir = orgs.open_dir(name).map_err(failed)?;
                let mut entries = dir.entries().map_err(failed)?.into_iter();
                if !entries.any(|entry| entry.name == CURRENT) {
                    std::fs::remove_dir_all(orgs.path().join(name)).map_err(failed)?;
                }
            }
        }
        Ok(())
    }

    fn dir(&self, trust: Trust, org: &str) -> Result<PathBuf> {
        if trust == Trust::Untrusted || !is_org_name(org) {
            let message = format!("there is no cache for {} jobs of {org:?}", trust.name());
            return Err(Error::invariant("machine.no_cache", message));
        }
        // GitHub ignores the case of names.
        Ok(self.root.join(trust.name()).join(org.to_ascii_lowercase()))
    }
}

/// Whether the caches of `job`, for which GitHub reports `result`, may be kept. Other
/// events can handle content of a pull request, also on the default branch.
pub fn may_promote(job: &TakenJob, result: &str) -> bool {
    let event = job.event.as_deref();
    result == "success"
        && job.trust != Trust::Untrusted
        && matches!(event, Some("push" | "schedule" | "workflow_dispatch"))
        && job.branch.is_some()
        && job.branch == job.default_branch
}

/// Copy everything in the folder `from` into the folder `to`, copy-on-write where the
/// file system can. The copy belongs to this user. Links must stay inside, and no file
/// may exist in both.
///
/// `ceiling: one file at a time, revisit: if preparing a home takes too long`.
pub fn clone_tree(from: &Path, to: &Path) -> Result<()> {
    let held = |path| HeldDir::open(path).map_err(|error| Error::from_io("machine.clone", error));
    clone_dir(&held(from)?, &held(to)?, 0)
}

/// `depth` is the number of folders between the root of the copy and `from`.
fn clone_dir(from: &HeldDir, to: &HeldDir, depth: usize) -> Result<()> {
    let failed = |name: &str, error: io::Error| {
        let message = format!("{}: {error}", from.path().join(name).display());
        Error::operational("machine.clone", message)
    };
    if depth > DEPTH {
        return Err(failed("", too_deep()));
    }
    for entry in from.entries().map_err(|e| failed("", e))? {
        let failed = |error| failed(&entry.name, error);
        let name = OsStr::new(&entry.name);
        match entry.kind {
            EntryKind::Link => {
                let target = from.read_link(name).map_err(failed)?;
                if !stays_inside(&target, depth) {
                    let link = from.path().join(name);
                    let message = format!("{} leads to {}", link.display(), target.display());
                    return Err(Error::operational("machine.clone_link", message));
                }
                to.create_link(&target, name).map_err(failed)?;
            }
            EntryKind::Dir => {
                let inner = from.open_dir(name).map_err(failed)?;
                let (new, is_new) = make_dir(to, name).map_err(failed)?;
                clone_dir(&inner, &new, depth + 1)?;
                if is_new {
                    // Last, because the folder can be read-only.
                    new.set_mode(entry.mode & 0o777).map_err(failed)?;
                }
            }
            EntryKind::File => {
                from.copy_file(name, to, &|_| true).map_err(failed)?;
            }
            EntryKind::Other => return Err(failed(io::Error::other("not a file"))),
        }
    }
    Ok(())
}

/// Whether a link in a folder `depth` levels below a root leads to a place below that
/// root. Only leading `..` are accepted: after another link they would mean another
/// folder than the text says.
pub(crate) fn stays_inside(target: &Path, depth: usize) -> bool {
    let parts: Vec<_> = target.components().collect();
    let up = parts
        .iter()
        .take_while(|part| matches!(part, Component::ParentDir))
        .count();
    let down = &parts[up..];
    up <= depth
        && !parts.is_empty()
        && down
            .iter()
            .all(|part| matches!(part, Component::Normal(_) | Component::CurDir))
}

/// Copy what a job left in `from`, see [`Caches::promote`]. `depth` more folders inside
/// each other are allowed.
fn copy_job_files(
    from: &HeldDir,
    to: &HeldDir,
    owner: Option<u32>,
    depth: usize,
) -> io::Result<()> {
    if depth == 0 {
        return Err(too_deep());
    }
    let of_job = |file: &HeldEntry| match owner {
        Some(_) => file.owner == owner,
        None => file.links == 1,
    };
    for entry in from.entries()? {
        let name = OsStr::new(&entry.name);
        match entry.kind {
            EntryKind::Dir => {
                let new = to.create_dir(name)?;
                copy_job_files(&from.open_dir(name)?, &new, owner, depth - 1)?;
                new.set_mode(entry.mode & 0o777)?;
            }
            EntryKind::File => {
                from.copy_file(name, to, &of_job)?;
            }
            EntryKind::Link | EntryKind::Other => {}
        }
    }
    Ok(())
}

/// Copy Rust from `home`, where the user `owner` installed it, into the folder `to`, from
/// which the homes of all jobs are made. Everything else in `home` stays out.
///
/// Links must stay in the home. An absolute one becomes relative, because a job has
/// another home.
#[cfg(unix)]
pub(crate) fn publish_tools(home: &Path, to: &HeldDir, owner: u32) -> io::Result<()> {
    let from = HeldDir::open(home)?;
    for folder in [".cargo/bin", ".rustup"] {
        let Some(tools) = job_folder(&from, folder)? else {
            return Err(io::Error::other(format!("{folder} is missing")));
        };
        let depth = folder.split('/').count();
        copy_tools(&tools, &make_dirs(to, folder)?, home, owner, depth)?;
    }
    Ok(())
}

/// `depth` is the number of folders between `home` and `from`, itself included.
#[cfg(unix)]
fn copy_tools(
    from: &HeldDir,
    to: &HeldDir,
    home: &Path,
    owner: u32,
    depth: usize,
) -> io::Result<()> {
    if depth > DEPTH {
        return Err(too_deep());
    }
    for entry in from.entries()? {
        let name = OsStr::new(&entry.name);
        let refused = |why: String| {
            let path = from.path().join(name);
            io::Error::other(format!("{} {why}", path.display()))
        };
        match entry.kind {
            EntryKind::Dir => {
                let new = to.create_dir(name)?;
                copy_tools(&from.open_dir(name)?, &new, home, owner, depth + 1)?;
                new.set_mode(entry.mode & 0o755)?;
            }
            EntryKind::File => {
                if !from.copy_file(name, to, &|file| file.owner == Some(owner))? {
                    return Err(refused("belongs to somebody else".to_string()));
                }
            }
            EntryKind::Link => {
                let mut target = from.read_link(name)?;
                if let Ok(inner) = target.strip_prefix(home) {
                    let up: PathBuf = std::iter::repeat_n("..", depth).collect();
                    target = up.join(inner);
                }
                if !stays_inside(&target, depth) {
                    return Err(refused(format!("leads to {}", target.display())));
                }
                to.create_link(&target, name)?;
            }
            EntryKind::Other => return Err(refused("is not a file".to_string())),
        }
    }
    Ok(())
}

/// Folders inside each other that are copied. Each level needs stack and open files.
const DEPTH: usize = 48;

fn too_deep() -> io::Error {
    io::Error::other("too many folders inside each other")
}

/// The folder `name` of `dir`, and whether it was made now.
fn make_dir(dir: &HeldDir, name: &OsStr) -> io::Result<(HeldDir, bool)> {
    match dir.create_dir(name) {
        Ok(new) => Ok((new, true)),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            Ok((dir.open_dir(name)?, false))
        }
        Err(error) => Err(error),
    }
}

/// The folder at `path` below `dir`, made if it is missing.
fn make_dirs(dir: &HeldDir, path: &str) -> io::Result<HeldDir> {
    match path.split_once('/') {
        None => Ok(make_dir(dir, OsStr::new(path))?.0),
        Some((first, rest)) => make_dirs(&make_dir(dir, OsStr::new(first))?.0, rest),
    }
}

/// The folder at `path` below `home`, if it exists and is reached without a link.
fn job_folder(home: &HeldDir, path: &str) -> io::Result<Option<HeldDir>> {
    let (first, rest) = path.split_once('/').unwrap_or((path, ""));
    let entry = home.open_dir(OsStr::new(first));
    match entry {
        Ok(dir) if rest.is_empty() => Ok(Some(dir)),
        Ok(dir) => job_folder(&dir, rest),
        // The kind of the error for a link differs between systems.
        Err(error) => match home.entries()?.iter().find(|entry| entry.name == first) {
            Some(entry) if entry.kind == EntryKind::Dir => Err(error),
            _ => Ok(None),
        },
    }
}
