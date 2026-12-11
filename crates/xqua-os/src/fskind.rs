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
