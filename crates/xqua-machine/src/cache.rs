//! Caches that stay warm without being shared: one per organization and class. A job
//! gets a copy of it, and only trusted jobs of the default branch replace it.

use std::{
    io,
    path::{Component, Path, PathBuf},
};

use xqua_os::{
    Error, FileMode, FileStat, Fs, Host, Result, Sharing, atomic_write, share_file_with_mode,
};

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
        clone_tree(host, &dir.join(name), home)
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
            for folder in KEPT {
                if is_real_dir(fs, home, folder)? {
                    copy_job_files(fs, &home.join(folder), &new.join(folder), owner)?;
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

/// Copy everything in the folder `from` into `to`, copy-on-write where the file system
/// can. Links must stay inside, and no file may exist in both.
///
/// `ceiling: one file at a time, revisit: if preparing a home takes too long`.
pub fn clone_tree(host: &Host<'_>, from: &Path, to: &Path) -> Result<()> {
    clone_dir(host.fs, from, to, 0)
}

/// `depth` is the number of folders between the root of the copy and `from`.
fn clone_dir(fs: &dyn Fs, from: &Path, to: &Path, depth: usize) -> Result<()> {
    let failed = |path: &Path, error: io::Error| {
        let message = format!("{}: {error}", path.display());
        Error::operational("machine.clone", message)
    };
    let new = fs.file_stat(to).map_err(|e| failed(to, e))?.is_none();
    fs.create_dir_all(to).map_err(|e| failed(to, e))?;
    for entry in fs.read_dir_strict(from).map_err(|e| failed(from, e))? {
        let (from, to) = (from.join(&entry.name), to.join(&entry.name));
        let Some(meta) = fs.file_stat(&from).map_err(|e| failed(&from, e))? else {
            return Err(failed(&from, io::ErrorKind::NotFound.into()));
        };
        if meta.is_symlink {
            let target = fs.read_link(&from).map_err(|e| failed(&from, e))?;
            if !stays_inside(&target, depth) {
                let message = format!("{} leads to {}", from.display(), target.display());
                return Err(Error::operational("machine.clone_link", message));
            }
            fs.create_symlink(&target, &to)
                .map_err(|e| failed(&to, e))?;
        } else if meta.is_dir {
            clone_dir(fs, &from, &to, depth + 1)?;
        } else {
            copy_file(fs, &from, &to, &meta).map_err(|e| failed(&from, e))?;
        }
    }
    if new && let Some(meta) = fs.file_stat(from).map_err(|e| failed(from, e))? {
        // Last, because the folder can be read-only.
        fs.set_file_mode(to, meta.mode & 0o777)
            .map_err(|e| failed(to, e))?;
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

/// Copy what a job left in `from`, see [`Caches::promote`].
fn copy_job_files(fs: &dyn Fs, from: &Path, to: &Path, owner: Option<u32>) -> io::Result<()> {
    fs.create_dir_all(to)?;
    for entry in fs.read_dir_strict(from)? {
        let (from, to) = (from.join(&entry.name), to.join(&entry.name));
        let Some(meta) = fs.file_stat(&from)? else {
            continue;
        };
        if meta.is_symlink {
            continue;
        }
        if meta.is_dir {
            copy_job_files(fs, &from, &to, owner)?;
        } else if fs.is_regular_file(&from)? && belongs_to(&from, owner)? {
            copy_file(fs, &from, &to, &meta)?;
        }
    }
    match fs.file_stat(from)? {
        Some(meta) => fs.set_file_mode(to, meta.mode & 0o777),
        None => Ok(()),
    }
}

fn copy_file(fs: &dyn Fs, from: &Path, to: &Path, meta: &FileStat) -> io::Result<()> {
    share_file_with_mode(fs, from, to, meta.mode & 0o777, false, Sharing::Reflink).map(|_| ())
}

fn belongs_to(path: &Path, owner: Option<u32>) -> io::Result<bool> {
    #[cfg(unix)]
    if let Some(id) = owner {
        use std::os::unix::fs::MetadataExt as _;
        return Ok(std::fs::symlink_metadata(path)?.uid() == id);
    }
    let _ = owner;
    xqua_os::is_single_link(path)
}

/// Whether `folder` exists below `home` and is reached without a link.
fn is_real_dir(fs: &dyn Fs, home: &Path, folder: &str) -> io::Result<bool> {
    let mut path = home.to_path_buf();
    for part in folder.split('/') {
        path.push(part);
        if !fs
            .file_stat(&path)?
            .is_some_and(|meta| meta.is_dir && !meta.is_symlink)
        {
            return Ok(false);
        }
    }
    Ok(true)
}
