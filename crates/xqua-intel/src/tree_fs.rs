//! Pure read-only in-memory `xqua_os::Fs` backed by a git commit tree (R2).
//!
//! Constructing `BaseIndexFile` runs `xqua-eco-rust` manifest and target
//! discovery exclusively through `GitTreeFs`, so dirty worktree manifests or
//! untracked files can never contaminate `<home>/intel/commits/<key>.json`.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Cursor, Read, Write},
    path::{Path, PathBuf},
};

use xqua_git::HeadFile;
use xqua_os::{DirEntry, FileMode, Fs, FsKind, LockHandle, Meta};

use crate::model::normalize_fs_path;

/// Metadata for a tree entry stored inside [`GitTreeFs`].
#[derive(Clone, Debug)]
struct TreeBlob {
    mode: String,
    bytes: Option<Vec<u8>>,
}

/// Read-only in-memory filesystem rooted at a repository toplevel for a single commit tree.
pub struct GitTreeFs {
    files: BTreeMap<PathBuf, TreeBlob>,
    dirs: BTreeSet<PathBuf>,
    children: BTreeMap<PathBuf, Vec<DirEntry>>,
}

impl GitTreeFs {
    /// Build a `GitTreeFs` rooted at `repo_root` from `ls_tree` entries and
    /// fetched blob contents (keyed by repo-relative POSIX path).
    pub fn from_tree(
        repo_root: &Path,
        entries: &[HeadFile],
        blobs: BTreeMap<String, Vec<u8>>,
    ) -> Self {
        let root = normalize_fs_path(repo_root);
        let mut files = BTreeMap::new();
        let mut dirs = BTreeSet::new();
        let mut dir_children: BTreeMap<PathBuf, BTreeMap<String, bool>> = BTreeMap::new();

        dirs.insert(root.clone());
        for entry in entries {
            // Skip git submodules (160000).
            if entry.mode == "160000" {
                continue;
            }
            let full = join_posix_under(&root, &entry.path);
            let bytes = blobs.get(&entry.path).cloned();
            files.insert(
                full.clone(),
                TreeBlob {
                    mode: entry.mode.clone(),
                    bytes,
                },
            );

            // Register file and all ancestor directories up to `root`.
            if let (Some(parent), Some(name)) = (full.parent(), full.file_name()) {
                dir_children
                    .entry(parent.to_path_buf())
                    .or_default()
                    .insert(name.to_string_lossy().into_owned(), false);
            }
            let mut cur = full.parent();
            while let Some(dir) = cur {
                let is_new = dirs.insert(dir.to_path_buf());
                if dir == root {
                    break;
                }
                if let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) {
                    dir_children
                        .entry(parent.to_path_buf())
                        .or_default()
                        .insert(name.to_string_lossy().into_owned(), true);
                }
                if !is_new {
                    break;
                }
                cur = dir.parent();
            }
        }

        let children = dir_children
            .into_iter()
            .map(|(dir, map)| {
                let list = map
                    .into_iter()
                    .map(|(name, is_dir)| DirEntry { name, is_dir })
                    .collect();
                (dir, list)
            })
            .collect();

        Self {
            files,
            dirs,
            children,
        }
    }
}

fn join_posix_under(root: &Path, rel_posix: &str) -> PathBuf {
    let mut out = root.to_path_buf();
    for segment in rel_posix.split('/').filter(|s| !s.is_empty() && *s != ".") {
        out.push(segment);
    }
    normalize_fs_path(&out)
}

fn read_only_err() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "GitTreeFs is read-only")
}

impl Fs for GitTreeFs {
    fn read(&self, p: &Path) -> io::Result<Vec<u8>> {
        let norm = normalize_fs_path(p);
        let Some(entry) = self.files.get(&norm) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} not in commit tree", norm.display()),
            ));
        };
        if entry.mode == "120000" {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("{} is a symlink in commit tree", norm.display()),
            ));
        }
        entry.bytes.clone().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} blob was not loaded in GitTreeFs", norm.display()),
            )
        })
    }

    fn open_read(&self, p: &Path) -> io::Result<Box<dyn Read>> {
        Ok(Box::new(Cursor::new(self.read(p)?)))
    }

    fn read_dir(&self, p: &Path) -> io::Result<Vec<DirEntry>> {
        let norm = normalize_fs_path(p);
        if !self.dirs.contains(&norm) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} is not a directory in commit tree", norm.display()),
            ));
        }
        Ok(self.children.get(&norm).cloned().unwrap_or_default())
    }

    fn metadata(&self, p: &Path) -> io::Result<Meta> {
        let norm = normalize_fs_path(p);
        if self.dirs.contains(&norm) {
            return Ok(Meta {
                len: 0,
                is_dir: true,
                readonly: true,
                modified_ms: None,
            });
        }
        if let Some(entry) = self.files.get(&norm) {
            return Ok(Meta {
                len: entry.bytes.as_ref().map_or(0, |b| b.len() as u64),
                is_dir: false,
                readonly: true,
                modified_ms: None,
            });
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{} not in commit tree", norm.display()),
        ))
    }

    fn create_dir_all(&self, _p: &Path) -> io::Result<()> {
        Err(read_only_err())
    }

    fn write_new(&self, _p: &Path, _bytes: &[u8], _mode: FileMode) -> io::Result<()> {
        Err(read_only_err())
    }

    fn create_writer(&self, _p: &Path, _mode: FileMode) -> io::Result<Box<dyn Write>> {
        Err(read_only_err())
    }

    fn append(&self, _p: &Path, _bytes: &[u8]) -> io::Result<()> {
        Err(read_only_err())
    }

    fn sync_file(&self, _p: &Path) -> io::Result<()> {
        Err(read_only_err())
    }

    fn sync_dir(&self, _p: &Path) -> io::Result<()> {
        Err(read_only_err())
    }

    fn rename(&self, _from: &Path, _to: &Path) -> io::Result<()> {
        Err(read_only_err())
    }

    fn remove_file(&self, _p: &Path) -> io::Result<()> {
        Err(read_only_err())
    }

    fn hard_link(&self, _from: &Path, _to: &Path) -> io::Result<()> {
        Err(read_only_err())
    }

    fn set_readonly(&self, _p: &Path, _on: bool) -> io::Result<()> {
        Err(read_only_err())
    }

    fn fs_kind(&self, _p: &Path) -> io::Result<FsKind> {
        Ok(FsKind::Local)
    }

    fn canonicalize(&self, p: &Path) -> io::Result<PathBuf> {
        Ok(normalize_fs_path(p))
    }

    fn open_lock(&self, _p: &Path) -> io::Result<Box<dyn LockHandle>> {
        Err(read_only_err())
    }
}
