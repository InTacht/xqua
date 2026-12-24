//! Classify a path's filesystem as local or network from a mount table.

use std::path::{Path, PathBuf};

use crate::seam::FsKind;

/// Filesystem types that cannot host xqua's locking story.
pub const NETWORK_FS_TYPES: &[&str] = &["nfs", "nfs4", "cifs", "smb3", "9p", "drvfs"];

/// Return true for a network filesystem type name.
pub fn is_network_fs(fstype: &str) -> bool {
    NETWORK_FS_TYPES.contains(&fstype) || fstype.starts_with("fuse.sshfs")
}

/// Classify `path` against a Linux mount table (the fixture-friendly form of
/// the real check). The longest matching mount point wins.
pub fn classify_mounts(table: &str, path: &Path) -> FsKind {
    let mut best: Option<usize> = None;
    for line in table.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let mount = unescape(cols[1]);
        let fstype = cols[2];
        if !is_network_fs(fstype) {
            continue;
        }
        if path_is_under(path, &mount) {
            let len = mount.as_os_str().len();
            if best.is_none_or(|current| len >= current) {
                best = Some(len);
            }
        }
    }
    match best {
        Some(_) => FsKind::Network,
        None => FsKind::Local,
    }
}

fn path_is_under(path: &Path, mount: &Path) -> bool {
    if mount == Path::new("/") {
        return true;
    }
    path == mount || path.starts_with(mount)
}

fn unescape(field: &str) -> PathBuf {
    let mut out = String::with_capacity(field.len());
    let bytes = field.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let code = &field[i + 1..i + 4];
            if let Ok(value) = u8::from_str_radix(code, 8) {
                out.push(value as char);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    PathBuf::from(out)
}

/// Where a path lies in its own file system, whatever it is mounted as.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Coord {
    /// Device of the file system, as `major:minor`.
    pub(crate) dev: String,
    /// The path from the root of that file system.
    pub(crate) path: PathBuf,
}

/// The mounts of this process, from `/proc/self/mountinfo`.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug)]
pub(crate) struct MountTable(std::collections::BTreeMap<u64, Mount>);

#[cfg(any(target_os = "linux", test))]
#[derive(Debug)]
struct Mount {
    parent: u64,
    dev: String,
    root: PathBuf,
    point: PathBuf,
}

#[cfg(any(target_os = "linux", test))]
impl MountTable {
    /// `None` when a line does not have the expected form.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let mut mounts = std::collections::BTreeMap::new();
        for line in text.lines() {
            let (fields, _) = line.split_once(" - ")?;
            let mut fields = fields.split(' ');
            let id = fields.next()?.parse().ok()?;
            let mount = Mount {
                parent: fields.next()?.parse().ok()?,
                dev: fields.next()?.to_string(),
                root: unescape_octal(fields.next()?)?,
                point: unescape_octal(fields.next()?)?,
            };
            fields.next()?;
            if mounts.insert(id, mount).is_some() {
                return None;
            }
        }
        (!mounts.is_empty()).then_some(Self(mounts))
    }

    /// Where `path`, which lies on mount `id`, is in its file system.
    pub(crate) fn coord(&self, id: u64, path: &Path) -> Option<Coord> {
        let mount = self.0.get(&id)?;
        let rest = path.strip_prefix(&mount.point).ok()?;
        Some(Coord {
            dev: mount.dev.clone(),
            path: mount.root.join(rest),
        })
    }

    /// Whether something is mounted at or below `place`, whatever path leads
    /// there. `None` when the table does not tell.
    pub(crate) fn mounted_inside(&self, place: &Coord) -> Option<bool> {
        for mount in self.0.values() {
            if mount.point == Path::new("/") {
                continue;
            }
            let point = self.coord(mount.parent, &mount.point)?;
            if point.dev == place.dev && point.path.starts_with(&place.path) {
                return Some(true);
            }
        }
        Some(false)
    }
}

/// Decode the `\\ooo` escapes of `mountinfo`.
#[cfg(any(target_os = "linux", test))]
fn unescape_octal(field: &str) -> Option<PathBuf> {
    let mut out = Vec::with_capacity(field.len());
    let mut rest = field.as_bytes();
    while let [first, tail @ ..] = rest {
        rest = if *first == b'\\' {
            let (code, tail) = tail.split_at_checked(3)?;
            let code = std::str::from_utf8(code).ok()?;
            out.push(u8::from_str_radix(code, 8).ok()?);
            tail
        } else {
            out.push(*first);
            tail
        };
    }
    String::from_utf8(out).ok().map(PathBuf::from)
}

/// Classify the real filesystem holding `path`.
pub fn fs_kind_real(path: &Path) -> std::io::Result<FsKind> {
    crate::sys::fs_kind_real(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fs_kind_real_nonexistent_child() {
        let base = std::env::temp_dir();
        let probe = base
            .join("xqua-nonexistent-fskind-probe")
            .join("nested")
            .join("home");
        assert!(
            !probe.exists(),
            "probe path must not exist: {}",
            probe.display()
        );
        let kind = fs_kind_real(&probe).expect("fs_kind_real on non-existent child");
        assert_eq!(kind, FsKind::Local);
    }
}
