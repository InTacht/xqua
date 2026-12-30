//! Read-only file mapping with safe fallback to owned heap bytes.

use std::{io, ops::Deref, path::Path};

use crate::sys::SysMappedBytes;

/// Read-only view over a file's bytes, backed by `mmap` on Unix and
/// `std::fs::read` on Windows (or empty/unmappable files).
pub struct MappedBytes {
    inner: MappedInner,
}

enum MappedInner {
    Mapped(SysMappedBytes),
    Owned(Vec<u8>),
}

impl MappedBytes {
    /// Open `path` for read-only access.
    pub fn open(path: &Path) -> io::Result<Self> {
        if let Some(mapped) = crate::sys::mmap_read_only(path)? {
            return Ok(Self {
                inner: MappedInner::Mapped(mapped),
            });
        }
        Ok(Self {
            inner: MappedInner::Owned(std::fs::read(path)?),
        })
    }
}

impl Deref for MappedBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match &self.inner {
            MappedInner::Mapped(mapped) => mapped.as_slice(),
            MappedInner::Owned(bytes) => bytes.as_slice(),
        }
    }
}

impl AsRef<[u8]> for MappedBytes {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn mapped_bytes_reads_empty_and_multipage_files() {
        let dir = xqua_test_support::scratch("mmap-basic");
        let empty = dir.join("empty.bin");
        fs::write(&empty, b"").expect("write empty");
        let view_empty = MappedBytes::open(&empty).expect("open empty");
        assert!(view_empty.is_empty());

        let multi = dir.join("multi.bin");
        let data: Vec<u8> = (0..16384).map(|i| (i % 251) as u8).collect();
        fs::write(&multi, &data).expect("write multi");
        let view_multi = MappedBytes::open(&multi).expect("open multi");
        assert_eq!(&*view_multi, data.as_slice());
    }

    #[cfg(unix)]
    #[test]
    fn mapped_bytes_unix_rename_while_mapped_reads_old_inode_and_drop_replaces() {
        let dir = xqua_test_support::scratch("mmap-rename");
        let target = dir.join("slab.bin");
        let old_bytes = vec![0xAA; 8192];
        let new_bytes = vec![0xBB; 8192];
        fs::write(&target, &old_bytes).expect("write old");

        let mapped = MappedBytes::open(&target).expect("open old");
        let tmp = dir.join("slab.tmp");
        fs::write(&tmp, &new_bytes).expect("write new");
        crate::replace_file(&tmp, &target).expect("replace while mapped");

        // Existing mapping keeps reading old inode bytes cleanly.
        assert_eq!(&*mapped, old_bytes.as_slice());
        drop(mapped);

        // New open sees the replaced file.
        let replaced = MappedBytes::open(&target).expect("open new");
        assert_eq!(&*replaced, new_bytes.as_slice());
    }
}
