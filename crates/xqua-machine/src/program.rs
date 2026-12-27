//! GitHub's runner program: download, check, unpack, and look for a new version daily.
//! GitHub refuses runners that are too old.
//!
//! The supervisor keeps the archive. The host unpacks it for its jobs, and checks it
//! again before that.

use std::{
    collections::BTreeSet,
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
};

use flate2::read::GzDecoder;
use ring::digest;
use serde::{Deserialize, Serialize};
use xqua_home::Home;
use xqua_os::{Error, FileMode, Host, Result, atomic_write};

use crate::{Github, Token, cache::stays_inside};

#[cfg(test)]
pub(crate) mod tests;

const DIR: &str = "machine/program";
const RECORD: &str = "program.json";
/// Seconds between two questions for a new version.
const INTERVAL: u64 = 24 * 60 * 60;
/// Limits of an archive. The one of version 2.339 has 6,179 entries and 292 MB.
const MAX_ENTRIES: usize = 100_000;
const MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// The downloaded runner program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    pub version: String,
    pub sha256: String,
    pub archive: PathBuf,
    /// Unix seconds when GitHub was last asked for the newest version.
    pub checked_at: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    v: u32,
    version: String,
    sha256: String,
    checked_at: u64,
}

/// The program that is on this machine, if any.
pub fn current_program(home: &Home, host: &Host<'_>) -> Result<Option<Program>> {
    let dir = home.path(DIR);
    let bytes = match host.fs.read(&dir.join(RECORD)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Error::from_io("machine.program_read", error)),
    };
    // An unreadable record is replaced like a missing one.
    let Some(record) = read_record(&bytes) else {
        return Ok(None);
    };
    let archive = dir.join(archive_name(&record.sha256));
    if host.fs.metadata(&archive).is_err() {
        return Ok(None);
    }
    Ok(Some(Program {
        version: record.version,
        sha256: record.sha256,
        archive,
        checked_at: record.checked_at,
    }))
}

fn read_record(bytes: &[u8]) -> Option<Record> {
    let record = serde_json::from_slice::<Record>(bytes).ok();
    record.filter(|record| record.v == 1)
}

/// The program that the user `owner` keeps in the folder `from`, unpacked in `to` in a
/// folder named by its checksum. Everything else in `to` is removed.
///
/// `owner` can change `from` at any time, so the archive is copied first, then checked,
/// and only the copy is unpacked. No link in `from` is followed.
#[cfg(unix)]
pub(crate) fn install_program(
    host: &Host<'_>,
    from: &Path,
    owner: u32,
    to: &Path,
) -> Result<PathBuf> {
    use std::ffi::OsStr;

    use xqua_os::{HeldDir, HeldEntry};

    let failed = |error: io::Error| {
        let message = format!("GitHub's runner program in {}: {error}", from.display());
        Error::operational("machine.program_read", message)
    };
    let from_dir = HeldDir::open(from).map_err(failed)?;
    let bytes = from_dir.read_file(OsStr::new(RECORD), 64 * 1024);
    // The checksum becomes the name of a folder.
    let hex = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    let record = read_record(&bytes.map_err(failed)?)
        .filter(|record| record.sha256.len() == 64 && record.sha256.bytes().all(hex));
    let record = record.ok_or_else(|| failed(io::ErrorKind::InvalidData.into()))?;
    let dir = HeldDir::open(to).map_err(failed)?;
    let program = to.join(&record.sha256);
    let entries = dir.entries().map_err(failed)?;
    if entries.iter().any(|entry| entry.name == record.sha256) {
        return Ok(program);
    }
    // Parts of an earlier try.
    for entry in entries.iter().filter(|entry| entry.name.contains('.')) {
        dir.remove_tree(OsStr::new(&entry.name)).map_err(failed)?;
    }
    let name = archive_name(&record.sha256);
    let own = |file: &HeldEntry| file.owner == Some(owner) && file.len <= MAX_BYTES;
    let copied = from_dir.copy_file(OsStr::new(&name), &dir, &own);
    if !copied.map_err(failed)? {
        return Err(failed(io::Error::other("the archive is not a usable file")));
    }
    let part = to.join("new.part");
    let unpacked = unpack_program(host, &to.join(&name), &record.sha256, &part);
    dir.remove_tree(OsStr::new(&name)).map_err(failed)?;
    unpacked?;
    dir.replace(OsStr::new("new.part"), OsStr::new(&record.sha256))
        .map_err(failed)?;
    for entry in entries {
        dir.remove_tree(OsStr::new(&entry.name)).map_err(failed)?;
    }
    Ok(program)
}

/// Ask GitHub for the newest program, at most once a day, and download it if it is
/// new. This can take minutes. After an error the old program is still there.
pub fn refresh_program(
    home: &Home,
    host: &Host<'_>,
    github: &Github<'_>,
    token: &Token,
    org: &str,
) -> Result<Program> {
    let now = host.clock.wall_ms() / 1000;
    let old = current_program(home, host)?;
    if let Some(old) = &old
        && now < old.checked_at.saturating_add(INTERVAL)
    {
        return Ok(old.clone());
    }
    let release = github.runner_program(token, org)?;
    let failed = |error| Error::from_io("machine.program_write", error);
    let fs = host.fs;
    let dir = home.path(DIR);
    let name = archive_name(&release.sha256);
    if old.is_none_or(|old| old.sha256 != release.sha256) {
        fs.create_dir_all(&dir).map_err(failed)?;
        let part = dir.join("download.part");
        let mut out = fs.create_writer(&part, FileMode::Private).map_err(failed)?;
        let sha256 = github.download(&release.url, &mut out)?;
        out.flush().map_err(failed)?;
        drop(out);
        if sha256 != release.sha256 {
            let _ = fs.remove_file(&part);
            return Err(wrong_checksum(&release.version));
        }
        fs.sync_file(&part)
            .and_then(|()| fs.rename(&part, &dir.join(&name)))
            .and_then(|()| fs.sync_dir(&dir))
            .map_err(failed)?;
    }
    let record = Record {
        v: 1,
        version: release.version,
        sha256: release.sha256,
        checked_at: now,
    };
    let text = serde_json::to_vec(&record).map_err(|error| failed(error.into()))?;
    atomic_write(fs, &dir, &dir.join(RECORD), &text, FileMode::Private).map_err(failed)?;
    for entry in fs.read_dir(&dir).map_err(failed)? {
        if entry.name != name && entry.name != RECORD {
            let _ = fs.remove_file(&dir.join(entry.name));
        }
    }
    Ok(Program {
        version: record.version,
        sha256: record.sha256,
        archive: dir.join(name),
        checked_at: now,
    })
}

/// Check `archive` and unpack it into the new folder `dir`. After an error `dir` does
/// not exist.
pub fn unpack_program(host: &Host<'_>, archive: &Path, sha256: &str, dir: &Path) -> Result<()> {
    let failed = |error| Error::from_io("machine.program_archive", error);
    let fs = host.fs;
    let mut hash = digest::Context::new(&digest::SHA256);
    let mut file = fs.open_read(archive).map_err(failed)?;
    let mut buffer = vec![0; 64 * 1024];
    loop {
        match file.read(&mut buffer).map_err(failed)? {
            0 => break,
            n => hash.update(&buffer[..n]),
        }
    }
    if xqua_os::hex(hash.finish().as_ref()) != sha256 {
        return Err(wrong_checksum(&archive.display().to_string()));
    }
    if fs.file_stat(dir).map_err(failed)?.is_some() {
        return Err(failed(io::ErrorKind::AlreadyExists.into()));
    }
    let unpacked = fs
        .create_dir_all(dir)
        .and_then(|()| fs.open_read(archive))
        .and_then(|file| unpack(host, file, dir));
    unpacked.map_err(|error| {
        let _ = fs.remove_dir_all(dir);
        failed(error)
    })
}

fn unpack(host: &Host<'_>, file: Box<dyn Read>, dir: &Path) -> io::Result<()> {
    let fs = host.fs;
    let refused = |path: &Path, why: &str| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: {why}", path.display()),
        )
    };
    // One byte more than allowed, so that a larger archive ends with an error.
    let mut archive = tar::Archive::new(GzDecoder::new(file).take(MAX_BYTES + 1));
    let mut links = Vec::new();
    let mut files = BTreeSet::new();
    for (count, entry) in archive.entries()?.enumerate() {
        let mut entry = entry?;
        let raw = entry.path()?.into_owned();
        let path = inner_path(&raw).ok_or_else(|| refused(&raw, "is outside the archive"))?;
        if count >= MAX_ENTRIES || entry.size() > MAX_BYTES {
            return Err(refused(&raw, "the archive is too large"));
        }
        let mode = entry.header().mode()?;
        if mode & 0o7000 != 0 {
            return Err(refused(&raw, "has special permissions"));
        }
        let parent = path.parent().unwrap_or(Path::new(""));
        match entry.header().entry_type() {
            tar::EntryType::Directory => fs.create_dir_all(&dir.join(&path))?,
            tar::EntryType::Regular if !path.as_os_str().is_empty() => {
                if !files.insert(path.clone()) {
                    return Err(refused(&raw, "is there twice"));
                }
                fs.create_dir_all(&dir.join(parent))?;
                let mut out = fs.create_writer(&dir.join(&path), FileMode::Private)?;
                if io::copy(&mut entry, &mut out)? != entry.size() {
                    return Err(refused(&raw, "ends too early"));
                }
                out.flush()?;
                drop(out);
                fs.set_file_mode(&dir.join(&path), mode & 0o777)?;
            }
            tar::EntryType::Symlink if !path.as_os_str().is_empty() => {
                let target = entry.link_name()?.unwrap_or_default().into_owned();
                if !stays_inside(&target, parent.components().count()) {
                    return Err(refused(&raw, "leads outside the archive"));
                }
                links.push((path, target));
            }
            _ => return Err(refused(&raw, "is not a file, folder or symbolic link")),
        }
    }
    // Links come last, and their folders before all of them. So nothing is written
    // through a link: a link in the way of a folder fails, because its name exists.
    for (path, _) in &links {
        fs.create_dir_all(&dir.join(path.parent().unwrap_or(Path::new(""))))?;
    }
    for (path, target) in links {
        fs.create_symlink(&target, &dir.join(path))?;
    }
    Ok(())
}

/// `path` without `.`, or `None` if it is absolute or has `..`.
fn inner_path(path: &Path) -> Option<PathBuf> {
    path.components()
        .filter(|part| !matches!(part, Component::CurDir))
        .map(|part| match part {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect()
}

fn archive_name(sha256: &str) -> String {
    format!("{sha256}.archive")
}

fn wrong_checksum(what: &str) -> Error {
    Error::operational(
        "machine.program_checksum",
        format!("the runner program {what} does not have the checksum that GitHub names"),
    )
}
