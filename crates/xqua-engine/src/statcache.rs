//! The stat cache: absolute path to
//! `(dev, ino, size, mtime_ns, ctime_ns, blob, hashed_at_ns)`. An entry is
//! trusted only when the tuple matches and both times are below `hashed_at`
//! minus 1 s, where `hashed_at` is the mtime of a sentinel rewritten at run
//! start on the same device (git's index rule). A path on a device without a
//! sentinel is never stored: a file there is remembered in memory for this run
//! only, when its filesystem is local and both its times are more than 3 s
//! older than the run. A gate run neither reads
//! nor writes any of it.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
    path::{Path, PathBuf},
    sync::Arc,
};

use serde::{Deserialize, Serialize};
use xqua_build::WarmFileHasher;
use xqua_cas::hash::{DOMAIN_BLOB, hash_stream, hex_encode};
use xqua_os::FsKind;

use crate::{
    clock::{self, MARGIN_NS, Sentinel, Stat, stat},
    keys::{self, ABSENT, DIR_TREE},
};

/// The margin of the in-memory rule: above the 2 s write-time tick of FAT and
/// exFAT.
const FOREIGN_MARGIN_NS: i128 = 3 * MARGIN_NS;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Entry {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_ns: i128,
    ctime_ns: i128,
    blob: String,
    hashed_at_ns: i128,
}

/// One hashed file: its blob id and the stat taken after hashing.
#[derive(Clone, Debug)]
pub(crate) struct Hashed {
    pub(crate) blob: String,
    pub(crate) stat: Stat,
}

/// The most that links to directories may add to one tree digest. Debian's
/// `/usr/lib/x86_64-linux-gnu` holds about 1.2 GB in 2,700 files.
#[derive(Clone, Copy, Debug)]
struct LinkCap {
    entries: u64,
    bytes: u64,
}

const LINK_CAP: LinkCap = LinkCap {
    entries: 100_000,
    bytes: 8 << 30,
};

/// How an archive starts that names its objects instead of holding them.
const THIN_ARCHIVE: &[u8] = b"!<thin>\n";

/// The cache of one engine dir profile.
pub(crate) struct StatCache {
    path: PathBuf,
    entries: BTreeMap<String, Entry>,
    /// Files hashed this run on devices without a sentinel. Never saved.
    foreign: BTreeMap<String, Hashed>,
    /// Whether each device seen without a sentinel is a local filesystem: a
    /// file server's clock says nothing about this run's start.
    local: BTreeMap<u64, bool>,
    fs_kind: fn(&Path) -> io::Result<FsKind>,
    /// By blob id: whether a file of a search folder is a thin archive.
    thin: BTreeMap<String, bool>,
    sentinels: Vec<Sentinel>,
    bypass: bool,
    dirty: bool,
    workdir: Option<PathBuf>,
    warm_hasher: Option<Arc<dyn WarmFileHasher>>,
    /// Directories that a followed link may not contain: the user's home and
    /// the xqua home, canonical.
    refused: Vec<PathBuf>,
    link_cap: LinkCap,
    /// Files actually hashed this run (for tests and the receipt).
    pub(crate) hashed: u64,
    /// Running boot id; `None` when the kernel has none or inside unit suites.
    boot_id: Option<xqua_os::BootId>,
}

impl StatCache {
    /// Load `path`; `bypass` (a gate) neither reads nor writes it.
    pub(crate) fn load(path: &Path, sentinels: Vec<Sentinel>, bypass: bool) -> Self {
        let boot_id = if xqua_os::in_suite() {
            None
        } else {
            xqua_os::boot_id()
        };
        Self::load_with_boot(path, sentinels, bypass, boot_id)
    }

    /// Load `path` scoped to an explicit `boot_id`.
    pub(crate) fn load_with_boot(
        path: &Path,
        sentinels: Vec<Sentinel>,
        bypass: bool,
        boot_id: Option<xqua_os::BootId>,
    ) -> Self {
        let boot_ok = match boot_id {
            Some(current) => {
                std::fs::read_to_string(path.with_extension("boot"))
                    .ok()
                    .map(|text| text.trim().to_string())
                    .as_deref()
                    == Some(current.to_string().as_str())
            }
            None => true,
        };
        let entries = if bypass || !boot_ok {
            BTreeMap::new()
        } else {
            xqua_os::MappedBytes::open(path)
                .ok()
                .and_then(|bytes| decode_statcache(&bytes))
                .unwrap_or_default()
        };
        StatCache {
            path: path.to_path_buf(),
            entries,
            foreign: BTreeMap::new(),
            local: BTreeMap::new(),
            fs_kind: resolved_fs_kind,
            thin: BTreeMap::new(),
            sentinels,
            bypass,
            dirty: false,
            workdir: None,
            warm_hasher: None,
            refused: Vec::new(),
            link_cap: LINK_CAP,
            hashed: 0,
            boot_id,
        }
    }

    /// Attach an optional warm file hasher for dev-mode statcache misses.
    /// Gate runs (`bypass == true`) always ignore and clear it.
    pub(crate) fn with_warm_hasher(
        mut self,
        workdir: PathBuf,
        hasher: Option<Arc<dyn WarmFileHasher>>,
    ) -> Self {
        if self.bypass {
            self.workdir = None;
            self.warm_hasher = None;
        } else {
            self.workdir = Some(workdir);
            self.warm_hasher = hasher;
        }
        self
    }

    /// Refuse to follow a link to any of `dirs` or to a directory above one.
    pub(crate) fn refusing_links_to(mut self, dirs: impl Iterator<Item = PathBuf>) -> Self {
        self.refused = dirs
            .filter(|dir| dir.is_absolute())
            .filter_map(|dir| canonical(&dir).ok())
            .collect();
        self
    }

    /// Persist the cache (atomic rename), unless bypassed or unchanged.
    pub(crate) fn save(&self) -> io::Result<()> {
        if self.bypass || !self.dirty {
            return Ok(());
        }
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, encode_statcache(&self.entries))?;
        xqua_os::replace_file(&tmp, &self.path)?;
        if let Some(boot) = self.boot_id {
            let boot_path = self.path.with_extension("boot");
            let want = boot.to_string();
            let current = std::fs::read_to_string(&boot_path)
                .ok()
                .map(|text| text.trim().to_string());
            if current.as_deref() != Some(want.as_str()) {
                let boot_tmp = self.path.with_extension("boot.tmp");
                std::fs::write(&boot_tmp, format!("{want}\n"))?;
                xqua_os::replace_file(&boot_tmp, &boot_path)?;
            }
        }
        Ok(())
    }

    /// The sentinels rewritten at the start of this run.
    pub(crate) fn sentinels(&self) -> &[Sentinel] {
        &self.sentinels
    }

    fn sentinel(&self, dev: u64) -> Option<&Sentinel> {
        self.sentinels.iter().find(|s| s.dev == dev)
    }

    /// Whether `path` is on a local device without a sentinel and both its
    /// times are more than the foreign margin older than this run.
    fn foreign_and_old(&mut self, path: &Path, stat: &Stat) -> bool {
        let old = self.sentinel(stat.dev).is_none()
            && self
                .sentinels
                .iter()
                .map(|s| s.mtime_ns)
                .min()
                .is_some_and(|start| {
                    stat.mtime_ns < start - FOREIGN_MARGIN_NS
                        && stat.ctime_ns < start - FOREIGN_MARGIN_NS
                });
        let fs_kind = self.fs_kind;
        old && *self
            .local
            .entry(stat.dev)
            .or_insert_with(|| fs_kind(path).is_ok_and(|kind| kind == FsKind::Local))
    }

    /// The blob id of a file, `None` when absent or a directory. Hashes, then
    /// stats. An error names the path. A FIFO, socket, or device is never
    /// opened: its `blob` is its type.
    pub(crate) fn file(&mut self, path: &Path) -> io::Result<Option<Hashed>> {
        self.hash_file(path).map_err(|e| at(path, e))
    }

    fn hash_file(&mut self, path: &Path) -> io::Result<Option<Hashed>> {
        let before = match stat(path)? {
            Some(before) if !before.is_dir => before,
            _ => {
                self.forget(path);
                return Ok(None);
            }
        };
        let name = path.to_string_lossy().into_owned();
        if !self.bypass
            && let Some(entry) = self.entries.get(&name)
            && entry.dev == before.dev
            && entry.ino == before.ino
            && entry.size == before.size
            && entry.mtime_ns == before.mtime_ns
            && entry.ctime_ns == before.ctime_ns
            && entry.mtime_ns < entry.hashed_at_ns - MARGIN_NS
            && entry.ctime_ns < entry.hashed_at_ns - MARGIN_NS
        {
            return Ok(Some(Hashed {
                blob: entry.blob.clone(),
                stat: before,
            }));
        }
        if !self.bypass
            && let Some(hashed) = self.foreign.get(&name)
            && hashed.stat == before
        {
            return Ok(Some(hashed.clone()));
        }
        let special = |kind: &str| Hashed {
            blob: kind.to_owned(),
            stat: before,
        };
        if let Some(kind) = special_kind(path)? {
            self.forget(path);
            return Ok(Some(special(kind)));
        }
        if !self.bypass
            && let (Some(workdir), Some(hasher)) = (&self.workdir, &self.warm_hasher)
            && let Ok(Some(blob)) = hasher.hash_file(workdir, path)
        {
            let after = stat(path)?.unwrap_or(before);
            if before == after {
                self.record_file(path, name, after, &blob);
            }
            return Ok(Some(Hashed { blob, stat: after }));
        }
        let blob = match open_input(path) {
            Ok(Ok(mut file)) => hex_encode(&hash_stream(DOMAIN_BLOB, &mut file as &mut dyn Read)?),
            Ok(Err(kind)) => {
                self.forget(path);
                return Ok(Some(special(kind)));
            }
            Err(error) if clock::absent(&error) => {
                self.forget(path);
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        self.hashed += 1;
        let after = stat(path)?.unwrap_or(before);
        if before == after && !self.bypass && self.foreign_and_old(path, &after) {
            self.foreign.insert(
                name.clone(),
                Hashed {
                    blob: blob.clone(),
                    stat: after,
                },
            );
        }
        self.record_file(path, name, after, &blob);
        Ok(Some(Hashed { blob, stat: after }))
    }

    fn record_file(&mut self, path: &Path, name: String, after: Stat, blob: &str) {
        if self.bypass {
            return;
        }
        match self.sentinel(after.dev).copied() {
            Some(sentinel) => {
                self.entries.insert(
                    name,
                    Entry {
                        dev: after.dev,
                        ino: after.ino,
                        size: after.size,
                        mtime_ns: after.mtime_ns,
                        ctime_ns: after.ctime_ns,
                        blob: blob.to_owned(),
                        hashed_at_ns: sentinel.mtime_ns,
                    },
                );
                self.dirty = true;
            }
            None => self.forget(path),
        }
    }

    fn forget(&mut self, path: &Path) {
        if self
            .entries
            .remove(path.to_string_lossy().as_ref())
            .is_some()
        {
            self.dirty = true;
        }
    }

    /// Forget every file and folder below `dir`, so that the next use hashes them. The
    /// caller saves.
    pub(crate) fn forget_below(&mut self, dir: &Path) {
        let below =
            |name: &str| Path::new(name.strip_prefix(DIR_KEY).unwrap_or(name)).starts_with(dir);
        let known = self.entries.len();
        self.entries.retain(|name, _| !below(name));
        self.foreign.retain(|name, _| !below(name));
        self.dirty |= self.entries.len() != known;
    }

    fn forget_dir(&mut self, path: &Path) {
        if self.entries.remove(&dir_cache_key(path)).is_some() {
            self.dirty = true;
        }
    }

    /// A directory's single-level listing digest, `None` when absent, not a
    /// directory, or truncated. Never calls `xqua_os::read_dir_counted` or fsyncs.
    pub(crate) fn dir_digest(&mut self, path: &Path) -> io::Result<Option<String>> {
        self.hash_dir(path).map_err(|e| at(path, e))
    }

    fn hash_dir(&mut self, path: &Path) -> io::Result<Option<String>> {
        let Some(before) = stat(path)? else {
            self.forget_dir(path);
            return Ok(None);
        };
        if !before.is_dir {
            self.forget_dir(path);
            return Ok(None);
        }
        let name = dir_cache_key(path);
        if !self.bypass
            && let Some(entry) = self.entries.get(&name)
            && entry.dev == before.dev
            && entry.ino == before.ino
            && entry.mtime_ns == before.mtime_ns
            && entry.ctime_ns == before.ctime_ns
            && entry.mtime_ns < entry.hashed_at_ns - MARGIN_NS
            && entry.ctime_ns < entry.hashed_at_ns - MARGIN_NS
        {
            return Ok(Some(entry.blob.clone()));
        }
        let digest = match xqua_build::hash_dir_listing(path) {
            Ok(xqua_build::DirDigestResult::Digest(digest)) => digest,
            Ok(xqua_build::DirDigestResult::Truncated) => {
                self.forget_dir(path);
                return Ok(None);
            }
            Err(error) if error.code == "io.not_found" => {
                self.forget_dir(path);
                return Ok(None);
            }
            Err(error) => return Err(io::Error::other(error.to_string())),
        };
        self.hashed += 1;
        let after = stat(path)?.unwrap_or(before);
        if !self.bypass && after.is_dir {
            match self.sentinel(after.dev).copied() {
                Some(sentinel) => {
                    self.entries.insert(
                        name,
                        Entry {
                            dev: after.dev,
                            ino: after.ino,
                            size: 0,
                            mtime_ns: after.mtime_ns,
                            ctime_ns: after.ctime_ns,
                            blob: digest.clone(),
                            hashed_at_ns: sentinel.mtime_ns,
                        },
                    );
                    self.dirty = true;
                }
                None => self.forget_dir(path),
            }
        }
        Ok(Some(digest))
    }

    /// A path's digest: a file's blob, a directory's tree digest, or
    /// `ABSENT`. Every file is passed to `seen`, with its stat and its blob.
    pub(crate) fn path(
        &mut self,
        path: &Path,
        seen: &mut dyn FnMut(&Path, &Stat, &str),
    ) -> io::Result<String> {
        match stat(path).map_err(|e| at(path, e))? {
            None => Ok(ABSENT.to_string()),
            Some(meta) if meta.is_dir => self.tree(path, &|_| false, seen),
            Some(_) => Ok(match self.file(path)? {
                Some(hashed) => {
                    seen(path, &hashed.stat, &hashed.blob);
                    format!("f:{}", hashed.blob)
                }
                None => ABSENT.to_string(),
            }),
        }
    }

    /// A directory's tree digest over sorted relative paths, executable bits,
    /// and blob ids. `skip` prunes directories by path.
    ///
    /// A link to a directory is followed, as cargo follows it, so a change
    /// behind the link changes the digest. Each real directory is read once; a
    /// further link to it records where it was first read, which also ends
    /// link cycles. What links add is capped, and a link to the home
    /// directory, the xqua home, or a directory above them is an error.
    pub(crate) fn tree(
        &mut self,
        root: &Path,
        skip: &dyn Fn(&Path) -> bool,
        seen: &mut dyn FnMut(&Path, &Stat, &str),
    ) -> io::Result<String> {
        let mut files: Vec<TreeFile> = Vec::new();
        let mut links = BTreeSet::new();
        let mut real_dirs = Vec::new();
        self.walk(root, root, &mut files, &mut links, None, seen, &mut |dir| {
            if dir != root && skip(dir) {
                return Visit::Skip;
            }
            real_dirs.push(dir.to_path_buf());
            Visit::Read
        })?;
        if !links.is_empty() {
            let canon_root = canonical(root)?;
            let mut read: BTreeMap<PathBuf, String> = real_dirs
                .iter()
                .map(|dir| {
                    let rel = dir.strip_prefix(root).unwrap_or(dir);
                    (canon_root.join(rel), relative(dir, root))
                })
                .collect();
            let mut left = self.link_cap;
            while let Some(link) = links.pop_first() {
                let target = canonical(&link)?;
                if !read.contains_key(&target) && !skip(&link) && !skip(&target) {
                    self.check_link_target(&target).map_err(|e| at(&link, e))?;
                }
                let budget = Some((link.as_path(), &mut left));
                self.walk(
                    root,
                    &link,
                    &mut files,
                    &mut links,
                    budget,
                    seen,
                    &mut |dir| {
                        let real = target.join(dir.strip_prefix(&link).unwrap_or(dir));
                        if skip(dir) || skip(&real) {
                            return Visit::Skip;
                        }
                        if let Some(first) = read.get(&real) {
                            return Visit::AlreadyRead(first.clone());
                        }
                        read.insert(real, relative(dir, root));
                        Visit::Read
                    },
                )?;
            }
        }
        Ok(tree_key(files))
    }

    /// The digest of a folder that the compiler or linker searches for
    /// libraries (`-L`): its files by content, its subfolders by name only.
    /// A library without a folder in its name is not looked up below them, and
    /// `/usr/lib` can hold many gigabytes there. What else can name a file
    /// there is in `docs/build-engine.md`. Equal to `path` when there is no
    /// subfolder, or when a file is a thin archive, whose objects lie elsewhere.
    pub(crate) fn search_dir(&mut self, root: &Path) -> io::Result<String> {
        if !stat(root)
            .map_err(|e| at(root, e))?
            .is_some_and(|meta| meta.is_dir)
        {
            return self.path(root, &mut |_, _, _| {});
        }
        let mut direct = Vec::new();
        let seen = &mut |path: &Path, stat: &Stat, blob: &str| {
            direct.push((path.to_path_buf(), *stat, blob.to_string()));
        };
        let mut subfolders = false;
        let mut files = Vec::new();
        let mut links = BTreeSet::new();
        self.walk(root, root, &mut files, &mut links, None, seen, &mut |dir| {
            if dir == root {
                Visit::Read
            } else {
                subfolders = true;
                Visit::AlreadyRead(String::new())
            }
        })?;
        if subfolders || !links.is_empty() {
            for (path, stat, blob) in &direct {
                if self.is_thin_archive(path, stat, blob)? {
                    return self.path(root, &mut |_, _, _| {});
                }
            }
        }
        for link in links {
            files.push((relative(&link, root), false, "dir:".to_string()));
        }
        Ok(tree_key(files))
    }

    /// Whether the file at `path`, just hashed as `blob`, is a thin archive.
    /// Its first bytes are read once per run and content.
    fn is_thin_archive(&mut self, path: &Path, hashed: &Stat, blob: &str) -> io::Result<bool> {
        if hashed.size < THIN_ARCHIVE.len() as u64 {
            return Ok(false);
        }
        if let Some(thin) = self.thin.get(blob) {
            return Ok(*thin);
        }
        let mut start = Vec::new();
        match open_input(path) {
            Ok(Ok(file)) => file
                .take(THIN_ARCHIVE.len() as u64)
                .read_to_end(&mut start)
                .map_err(|e| at(path, e))?,
            Ok(Err(_)) => return Ok(false),
            Err(error) if clock::absent(&error) => return Ok(false),
            Err(error) => return Err(at(path, error)),
        };
        let thin = start == THIN_ARCHIVE;
        if stat(path).map_err(|e| at(path, e))? == Some(*hashed) {
            self.thin.insert(blob.to_string(), thin);
        }
        Ok(thin)
    }

    /// The tree digest of a build script's `OUT_DIR`. A link to a directory
    /// is recorded as its text and not entered: the script's output is the
    /// link, and its target may hold the target directory (`cxx-build` links
    /// to the package root), which every build changes. Such a digest starts
    /// with `LINKED` instead of `t:`, because it does not cover the output's
    /// content: see `linked_out_dir`.
    pub(crate) fn out_dir_tree(&mut self, root: &Path) -> io::Result<String> {
        let mut files = Vec::new();
        let mut links = BTreeSet::new();
        let seen = &mut |_: &Path, _: &Stat, _: &str| {};
        self.walk(root, root, &mut files, &mut links, None, seen, &mut |_| {
            Visit::Read
        })?;
        let linked = !links.is_empty();
        for link in links {
            let text = std::fs::read_link(&link).map_err(|e| at(&link, e))?;
            let text = format!("link:{}", text.to_string_lossy());
            files.push((relative(&link, root), false, text));
        }
        let key = tree_key(files);
        Ok(match key.strip_prefix("t:") {
            Some(hash) if linked => format!("{LINKED}{hash}"),
            _ => key,
        })
    }

    fn check_link_target(&self, target: &Path) -> io::Result<()> {
        let what = if target.parent().is_none() {
            "a filesystem root"
        } else if self.refused.iter().any(|dir| dir.starts_with(target)) {
            "a directory that holds the home directory or the xqua home"
        } else {
            return Ok(());
        };
        Err(io::Error::other(format!(
            "links to {what} ({}), which is not hashed",
            target.display()
        )))
    }

    /// Hash the files below `start`, asking `visit` before each directory.
    /// Links to directories are collected in `links`, not entered. Below a
    /// followed link, `budget` names it and holds what may still be read.
    #[allow(clippy::too_many_arguments)]
    fn walk(
        &mut self,
        root: &Path,
        start: &Path,
        files: &mut Vec<TreeFile>,
        links: &mut BTreeSet<PathBuf>,
        mut budget: Option<(&Path, &mut LinkCap)>,
        seen: &mut dyn FnMut(&Path, &Stat, &str),
        visit: &mut dyn FnMut(&Path) -> Visit,
    ) -> io::Result<()> {
        let mut stack = vec![start.to_path_buf()];
        while let Some(dir) = stack.pop() {
            match visit(&dir) {
                Visit::Read => {}
                Visit::Skip => continue,
                Visit::AlreadyRead(first) => {
                    files.push((relative(&dir, root), false, format!("dir:{first}")));
                    continue;
                }
            }
            let entries = match std::fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(error) if clock::absent(&error) => continue,
                Err(error) if budget.is_some() && closed(&dir, &error) => {
                    files.push((relative(&dir, root), false, "unreadable".to_string()));
                    continue;
                }
                Err(error) => return Err(at(&dir, error)),
            };
            for entry in entries {
                if xqua_os::termination_requested() {
                    return Err(at(&dir, io::Error::other("cancelled")));
                }
                let entry = entry.map_err(|e| at(&dir, e))?;
                let path = entry.path();
                let kind = entry.file_type().map_err(|e| at(&path, e))?;
                if let Some((link, left)) = &mut budget {
                    left.spend(&path, kind.is_dir()).map_err(|e| at(link, e))?;
                }
                if kind.is_dir() {
                    stack.push(path);
                } else if kind.is_symlink()
                    && stat(&path)
                        .map_err(|e| at(&path, e))?
                        .is_some_and(|st| st.is_dir)
                {
                    links.insert(path);
                } else if let Some(hashed) = self.file(&path)? {
                    seen(&path, &hashed.stat, &hashed.blob);
                    files.push((relative(&path, root), hashed.stat.executable, hashed.blob));
                }
            }
        }
        Ok(())
    }
}

impl LinkCap {
    /// Take one entry, and a regular file's bytes, before it is read.
    fn spend(&mut self, path: &Path, is_dir: bool) -> io::Result<()> {
        let size = if is_dir {
            0
        } else {
            match std::fs::metadata(path) {
                Ok(meta) if meta.is_file() => meta.len(),
                Ok(_) => 0,
                Err(error) if clock::absent(&error) => 0,
                Err(error) => return Err(at(path, error)),
            }
        };
        match (self.entries.checked_sub(1), self.bytes.checked_sub(size)) {
            (Some(entries), Some(bytes)) => {
                *self = LinkCap { entries, bytes };
                Ok(())
            }
            _ => Err(io::Error::other(format!(
                "links to directories lead to more than {} entries or {} GiB, too much to hash (stopped at {})",
                LINK_CAP.entries,
                LINK_CAP.bytes >> 30,
                path.display()
            ))),
        }
    }
}

/// The prefix of an `OUT_DIR` digest that holds links to directories.
const LINKED: &str = "l:";

/// Whether an `out_dir_tree` digest holds links to directories, whose content
/// it does not cover.
pub(crate) fn linked_out_dir(digest: &str) -> bool {
    digest.starts_with(LINKED)
}

/// One tree digest row: the relative path, the executable bit, and the blob
/// id or a marker.
type TreeFile = (String, bool, String);

fn tree_key(mut files: Vec<TreeFile>) -> String {
    files.sort();
    format!("t:{}", keys::key(DIR_TREE, &[&keys::canon(&files)]))
}

/// Whether nothing below `dir` can be reached: neither listed nor opened by
/// name. Cargo skips every unreadable directory; one that still opens files
/// by name could hide a change, so it stays an error.
fn closed(dir: &Path, error: &io::Error) -> bool {
    let denied = |e: &io::Error| e.kind() == io::ErrorKind::PermissionDenied;
    denied(error) && xqua_os::file_stat(&dir.join(".")).is_err_and(|e| denied(&e))
}

/// The type of a FIFO, socket, or device, which must not be opened: a FIFO
/// blocks or hands over job tokens, and a device may never end.
fn special_kind(path: &Path) -> io::Result<Option<&'static str>> {
    match std::fs::metadata(path) {
        Ok(meta) => Ok(special_type(meta.file_type())),
        Err(error) if clock::absent(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
fn special_type(kind: std::fs::FileType) -> Option<&'static str> {
    use std::os::unix::fs::FileTypeExt;
    [
        (kind.is_fifo(), "special:fifo"),
        (kind.is_socket(), "special:socket"),
        (kind.is_char_device(), "special:char"),
        (kind.is_block_device(), "special:block"),
    ]
    .into_iter()
    .find_map(|(is, name)| is.then_some(name))
}

#[cfg(not(unix))]
fn special_type(_kind: std::fs::FileType) -> Option<&'static str> {
    None
}

/// Open a file to hash it, or return its type when a FIFO or device took its
/// place after `special_kind`. The open never waits.
fn open_input(path: &Path) -> io::Result<Result<std::fs::File, &'static str>> {
    let file = xqua_os::open_read_nonblocking(path)?;
    let special = special_type(file.metadata()?.file_type());
    Ok(special.map_or(Ok(file), Err))
}

/// What a tree walk does with a directory.
enum Visit {
    Read,
    Skip,
    /// Already read under this relative path.
    AlreadyRead(String),
}

/// `error` with the path it happened at.
pub(crate) fn at(path: &Path, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{}: {error}", path.display()))
}

fn canonical(path: &Path) -> io::Result<PathBuf> {
    std::fs::canonicalize(path)
        .map(xqua_os::simplify_windows_verbatim)
        .map_err(|e| at(path, e))
}

/// `path` below `root` with `/` separators; empty for `root` itself.
fn relative(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// The filesystem kind behind `path`, following symlinks as `stat` does.
fn resolved_fs_kind(path: &Path) -> io::Result<FsKind> {
    let path = xqua_os::simplify_windows_verbatim(std::fs::canonicalize(path)?);
    xqua_os::fs_kind(&path)
}

/// How the name of a directory starts among the entries.
const DIR_KEY: &str = "dir\0";

fn dir_cache_key(path: &Path) -> String {
    format!("{DIR_KEY}{}", path.to_string_lossy())
}

fn encode_statcache(entries: &BTreeMap<String, Entry>) -> Vec<u8> {
    let mut w = xqua_cas::slab::SlabWriter::with_capacity(entries.len() * 96 + 16);
    w.write_u32(entries.len() as u32);
    for (path, entry) in entries {
        w.write_str(path);
        w.write_u64(entry.dev);
        w.write_u64(entry.ino);
        w.write_u64(entry.size);
        w.write_i128(entry.mtime_ns);
        w.write_i128(entry.ctime_ns);
        w.write_str(&entry.blob);
        w.write_i128(entry.hashed_at_ns);
    }
    xqua_cas::slab::encode_slab(xqua_cas::slab::SlabKind::StatCache, &w.into_bytes())
}

fn decode_statcache(bytes: &[u8]) -> Option<BTreeMap<String, Entry>> {
    if bytes.starts_with(&xqua_cas::slab::SLAB_MAGIC) {
        let body = xqua_cas::slab::decode_slab(bytes, xqua_cas::slab::SlabKind::StatCache)?;
        let mut r = xqua_cas::slab::SlabReader::new(body);
        let count = usize::try_from(r.read_u32()?).ok()?;
        let mut entries = BTreeMap::new();
        for _ in 0..count {
            let path = r.read_str()?.to_string();
            let dev = r.read_u64()?;
            let ino = r.read_u64()?;
            let size = r.read_u64()?;
            let mtime_ns = r.read_i128()?;
            let ctime_ns = r.read_i128()?;
            let blob = r.read_str()?.to_string();
            let hashed_at_ns = r.read_i128()?;
            entries.insert(
                path,
                Entry {
                    dev,
                    ino,
                    size,
                    mtime_ns,
                    ctime_ns,
                    blob,
                    hashed_at_ns,
                },
            );
        }
        return r.is_empty().then_some(entries);
    }
    serde_json::from_slice(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::touch;

    fn scratch(name: &str) -> PathBuf {
        xqua_test_support::scratch(&format!("statcache-{name}"))
    }

    #[test]
    fn test_statcache_racy() {
        let dir = scratch("racy");
        let file = dir.join("a.rs");
        std::fs::write(&file, b"one").unwrap();
        let cache_path = dir.join("statcache");
        // A file written in the same second as the sentinel is hashed every
        // time: the entry is stored but never trusted.
        let sentinel = touch(&dir.join("clock")).unwrap();
        let mut cache = StatCache::load(&cache_path, vec![sentinel], false);
        let first = cache.file(&file).unwrap().unwrap().blob;
        cache.save().unwrap();
        let mut cache = StatCache::load(&cache_path, vec![sentinel], false);
        assert_eq!(cache.file(&file).unwrap().unwrap().blob, first);
        assert_eq!(cache.hashed, 1, "a racy entry is never trusted");
        // An entry hashed long after the write is trusted.
        let later = Sentinel {
            mtime_ns: sentinel.mtime_ns + 5 * MARGIN_NS,
            ..sentinel
        };
        let mut cache = StatCache::load(&cache_path, vec![later], false);
        cache.file(&file).unwrap();
        cache.save().unwrap();
        let mut cache = StatCache::load(&cache_path, vec![later], false);
        cache.file(&file).unwrap();
        assert_eq!(cache.hashed, 0, "a settled entry is trusted");
        // A content change of the same size changes mtime and ctime: rehashed.
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&file, b"two").unwrap();
        let mut cache = StatCache::load(&cache_path, vec![later], false);
        let second = cache.file(&file).unwrap().unwrap().blob;
        assert_ne!(second, first);
        assert_eq!(cache.hashed, 1);
        // A path on a device without a sentinel is never cached.
        let foreign = Sentinel {
            dev: sentinel.dev.wrapping_add(1),
            ..later
        };
        let mut cache = StatCache::load(&dir.join("other"), vec![foreign], false);
        cache.file(&file).unwrap();
        assert!(cache.entries.is_empty());
    }

    /// An old file on a device without a sentinel is hashed once per run, and
    /// nothing about it reaches the next run.
    #[test]
    fn test_statcache_foreign_device_hashes_once_per_run() {
        let dir = scratch("foreign");
        let file = dir.join("a.lib");
        std::fs::write(&file, b"one").unwrap();
        let clock = touch(&dir.join("clock")).unwrap();
        let foreign = |offset| Sentinel {
            dev: clock.dev.wrapping_add(1),
            mtime_ns: clock.mtime_ns + offset,
            ..clock
        };
        let cache_path = dir.join("statcache");
        let hashes_on = |sentinel, bypass, fs_kind| {
            let mut cache = StatCache::load(&cache_path, vec![sentinel], bypass);
            cache.fs_kind = fs_kind;
            let first = cache.file(&file).unwrap().unwrap().blob;
            assert_eq!(cache.file(&file).unwrap().unwrap().blob, first);
            cache.save().unwrap();
            cache.hashed
        };
        let hashes = |sentinel, bypass| hashes_on(sentinel, bypass, resolved_fs_kind);
        assert_eq!(hashes(foreign(5 * MARGIN_NS), false), 1);
        assert_eq!(hashes(foreign(5 * MARGIN_NS), false), 1, "not persisted");
        assert!(!cache_path.exists());
        assert_eq!(hashes(foreign(0), false), 2, "written during the run");
        // One FAT tick plus the common margin is still too young.
        assert_eq!(hashes(foreign(5 * MARGIN_NS / 2), false), 2, "FAT tick");
        for fs_kind in [
            (|_| Ok(FsKind::Network)) as fn(&Path) -> io::Result<FsKind>,
            |_| Err(io::Error::other("unknown")),
        ] {
            let later = foreign(5 * MARGIN_NS);
            assert_eq!(hashes_on(later, false, fs_kind), 2, "not known to be local");
        }
        assert_eq!(hashes(foreign(5 * MARGIN_NS), true), 2, "a gate rehashes");

        let mut cache = StatCache::load(&cache_path, vec![foreign(5 * MARGIN_NS)], false);
        let first = cache.file(&file).unwrap().unwrap().blob;
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&file, b"two").unwrap();
        assert_ne!(cache.file(&file).unwrap().unwrap().blob, first);
        assert_eq!(cache.hashed, 2, "a change is seen in the same run");
    }

    #[test]
    fn test_gate_statcache_bypass() {
        let dir = scratch("gate");
        let file = dir.join("a.rs");
        std::fs::write(&file, b"one").unwrap();
        let sentinel = touch(&dir.join("clock")).unwrap();
        let later = Sentinel {
            mtime_ns: sentinel.mtime_ns + 5 * MARGIN_NS,
            ..sentinel
        };
        let cache_path = dir.join("statcache");
        let mut cache = StatCache::load(&cache_path, vec![later], false);
        cache.file(&file).unwrap();
        cache.save().unwrap();
        // A gate run rehashes even a trusted entry and writes nothing.
        let mut gate = StatCache::load(&cache_path, vec![later], true);
        gate.file(&file).unwrap();
        gate.path(&dir, &mut |_, _, _| {}).unwrap();
        assert_eq!(
            gate.hashed, 4,
            "the file, then a.rs, clock, and statcache in the tree"
        );
        let before = std::fs::read(&cache_path).unwrap();
        gate.save().unwrap();
        assert_eq!(std::fs::read(&cache_path).unwrap(), before);
    }

    #[cfg(unix)]
    #[test]
    fn test_tree_follows_directory_links_and_tracks_their_content() {
        use std::os::unix::fs::symlink;
        let dir = scratch("dirlink");
        let root = dir.join("pkg");
        let outside = dir.join("outside");
        for sub in [root.join("real"), outside.join("deep")] {
            std::fs::create_dir_all(sub).unwrap();
        }
        std::fs::write(root.join("real/a"), b"a").unwrap();
        std::fs::write(outside.join("deep/b"), b"one").unwrap();
        let digest = || {
            StatCache::load(Path::new(""), Vec::new(), true)
                .path(&root, &mut |_, _, _| {})
                .unwrap()
        };
        let plain = digest();
        symlink(&outside, root.join("out")).unwrap();
        let linked = digest();
        assert_ne!(linked, plain);
        // A change behind the link changes the digest.
        std::fs::write(outside.join("deep/b"), b"two").unwrap();
        let changed = digest();
        assert_ne!(changed, linked);
        // Links to directories already read, to the root itself, and between
        // each other all terminate, and are part of the digest.
        symlink("real", root.join("alias")).unwrap();
        let aliased = digest();
        assert_ne!(aliased, changed);
        symlink("..", root.join("real/up")).unwrap();
        symlink(&root, outside.join("back")).unwrap();
        symlink(&outside, outside.join("deep/self")).unwrap();
        let cyclic = digest();
        assert_ne!(cyclic, aliased);
        std::fs::write(outside.join("deep/b"), b"three").unwrap();
        assert_ne!(digest(), cyclic);
        // A filesystem root is refused by name rather than walked.
        symlink("/", root.join("everything")).unwrap();
        let error = StatCache::load(Path::new(""), Vec::new(), true)
            .path(&root, &mut |_, _, _| {})
            .unwrap_err()
            .to_string();
        assert!(error.contains("pkg/everything: "), "{error}");
    }

    #[test]
    fn test_search_dir_reads_only_its_direct_entries() {
        let dir = scratch("search-dir");
        let libs = dir.join("libs");
        std::fs::create_dir_all(&libs).unwrap();
        std::fs::write(libs.join("liba.a"), b"one").unwrap();
        let mut cache = StatCache::load(Path::new(""), Vec::new(), true);
        let mut digest = || {
            let before = cache.hashed;
            let digest = cache.search_dir(&libs).unwrap();
            (digest, cache.hashed - before)
        };
        let flat = digest();
        // Records of earlier versions stay valid for a folder without subfolders.
        let full = StatCache::load(Path::new(""), Vec::new(), true)
            .path(&libs, &mut |_, _, _| {})
            .unwrap();
        assert_eq!(flat, (full, 1));
        std::fs::create_dir_all(libs.join("sub/deep")).unwrap();
        let with_sub = digest();
        assert_ne!(with_sub.0, flat.0, "a new subfolder");
        std::fs::write(libs.join("sub/deep/x"), b"x").unwrap();
        assert_eq!(digest(), with_sub, "its content is not read");
        std::fs::write(libs.join("liba.a"), b"two").unwrap();
        let changed = digest();
        assert_ne!(changed.0, with_sub.0, "a changed library");
        std::fs::write(libs.join("libb.a"), b"two").unwrap();
        let added = digest();
        assert_ne!(added.0, changed.0, "an added library");
        std::fs::rename(libs.join("libb.a"), libs.join("libc.a")).unwrap();
        assert_ne!(digest().0, added.0, "a renamed library");
        std::fs::remove_file(libs.join("libc.a")).unwrap();
        assert_eq!(digest(), changed, "a removed library");
        std::fs::remove_dir_all(libs.join("sub")).unwrap();
        std::fs::write(libs.join("sub"), b"").unwrap();
        assert_ne!(digest().0, changed.0, "a file in place of the subfolder");
        assert_eq!(cache.search_dir(&dir.join("none")).unwrap(), ABSENT);
    }

    #[test]
    fn test_search_dir_reads_the_members_of_a_thin_archive() {
        let dir = scratch("search-dir-thin");
        let libs = dir.join("libs");
        std::fs::create_dir_all(libs.join("liba.a.p")).unwrap();
        let put = |name: &str, body: &str| std::fs::write(libs.join(name), body).unwrap();
        put("liba.a", "!<arch>\nmember");
        put("short", "!<th");
        put("liba.a.p/a.o", "one");
        let later = Sentinel {
            mtime_ns: touch(&dir.join("clock")).unwrap().mtime_ns + 5 * MARGIN_NS,
            ..touch(&dir.join("clock")).unwrap()
        };
        let mut cache = StatCache::load(Path::new(""), vec![later], false);
        let plain = cache.search_dir(&libs).unwrap();
        put("liba.a.p/a.o", "two");
        assert_eq!(cache.search_dir(&libs).unwrap(), plain);
        // Another length: the clock of Windows can give both writes one time.
        put("liba.a", "!<thin>\nmembers");
        let thin = cache.search_dir(&libs).unwrap();
        assert_eq!(thin, cache.path(&libs, &mut |_, _, _| {}).unwrap());
        let hashed = cache.hashed;
        assert_eq!(cache.search_dir(&libs).unwrap(), thin);
        assert_eq!(cache.hashed, hashed, "unchanged files come from the cache");
        std::thread::sleep(std::time::Duration::from_millis(20));
        put("liba.a.p/a.o", "three");
        assert_ne!(cache.search_dir(&libs).unwrap(), thin, "a member");
        #[cfg(unix)]
        {
            std::fs::rename(libs.join("liba.a"), dir.join("real.a")).unwrap();
            std::os::unix::fs::symlink("../real.a", libs.join("liba.a")).unwrap();
            let linked = cache.search_dir(&libs).unwrap();
            put("liba.a.p/a.o", "fourth");
            assert_ne!(cache.search_dir(&libs).unwrap(), linked, "behind a link");
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_search_dir_follows_links_to_files_only() {
        use std::os::unix::fs::symlink;
        let dir = scratch("search-dir-link");
        let (libs, real) = (dir.join("libs"), dir.join("real"));
        for sub in [&libs, &real] {
            std::fs::create_dir_all(sub).unwrap();
        }
        std::fs::write(real.join("liba.so.1"), b"one").unwrap();
        symlink("../real/liba.so.1", libs.join("liba.so")).unwrap();
        symlink("../real", libs.join("dir")).unwrap();
        symlink("/", libs.join("everything")).unwrap();
        symlink("../real/later", libs.join("libb.so")).unwrap();
        let digest = || {
            StatCache::load(Path::new(""), Vec::new(), true)
                .search_dir(&libs)
                .unwrap()
        };
        let first = digest();
        std::fs::write(real.join("other"), b"x").unwrap();
        assert_eq!(digest(), first, "behind a link to a folder");
        std::fs::write(real.join("liba.so.1"), b"two").unwrap();
        let changed = digest();
        assert_ne!(changed, first, "the target of a link");
        std::fs::write(real.join("later"), b"x").unwrap();
        assert_ne!(digest(), changed, "a target that was missing");
    }

    #[cfg(unix)]
    #[test]
    fn test_out_dir_tree_records_directory_links_without_entering() {
        use std::os::unix::fs::symlink;
        let dir = scratch("out-dir-link");
        let out = dir.join("out");
        for sub in ["out/crate", "pkg/target", "other"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        let digest = || {
            StatCache::load(Path::new(""), Vec::new(), true)
                .out_dir_tree(&out)
                .unwrap()
        };
        let plain = digest();
        symlink("../../pkg", out.join("crate/me")).unwrap();
        let linked = digest();
        assert_ne!(linked, plain);
        assert!(linked_out_dir(&linked) && !linked_out_dir(&plain));
        std::fs::write(dir.join("pkg/target/built"), b"new").unwrap();
        assert_eq!(digest(), linked, "the target is not part of the output");
        std::fs::remove_file(out.join("crate/me")).unwrap();
        symlink("../../other", out.join("crate/me")).unwrap();
        assert_ne!(digest(), linked, "a retargeted link is a change");
    }

    #[cfg(unix)]
    #[test]
    fn test_tree_records_special_files_by_type_without_opening_them() {
        let dir = scratch("special");
        let root = dir.join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(dir.join("outside")).unwrap();
        // Opening a FIFO without a writer blocks, and `/dev/zero` never ends,
        // so the digests run on a thread with a deadline.
        let _fifos = [root.join("fifo"), dir.join("outside/fifo")]
            .map(|fifo| xqua_os::Jobserver::create(&fifo, 0).unwrap());
        // The handle keeps a writer open and removes its path when dropped, so
        // a renamed FIFO is left without a writer.
        let idle = dir.join("idle");
        let made = xqua_os::Jobserver::create(&dir.join("made"), 0).unwrap();
        std::fs::rename(dir.join("made"), &idle).unwrap();
        drop(made);
        std::os::unix::fs::symlink("/dev/zero", root.join("zero")).unwrap();
        std::os::unix::fs::symlink("../outside", root.join("link")).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let digest = |path: &Path| {
                StatCache::load(Path::new(""), Vec::new(), true)
                    .path(path, &mut |_, _, _| {})
                    .unwrap()
            };
            // As when a FIFO replaces a file after the type check.
            let swapped = open_input(&idle).unwrap().unwrap_err();
            assert_eq!(swapped, "special:fifo");
            let direct = digest(&root.join("fifo"));
            let before = digest(&root);
            std::fs::remove_file(root.join("fifo")).unwrap();
            std::fs::write(root.join("fifo"), b"").unwrap();
            tx.send((direct, before, digest(&root))).unwrap();
        });
        let (direct, before, after) = rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("a special file was opened");
        assert_eq!(direct, "f:special:fifo");
        assert_ne!(before, after, "the type is part of the digest");
    }

    #[cfg(unix)]
    #[test]
    fn test_followed_links_are_capped_and_never_reach_a_home() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = scratch("link-cap");
        let root = dir.join("root");
        let big = dir.join("user/big");
        for sub in [&root, &big] {
            std::fs::create_dir_all(sub).unwrap();
        }
        for name in ["a", "b", "c"] {
            std::fs::write(big.join(name), b"0123456789").unwrap();
            std::fs::write(root.join(name), b"0123456789").unwrap();
        }
        symlink(&big, root.join("big")).unwrap();
        let digest = |entries, bytes, home: &Path| {
            let mut cache = StatCache::load(Path::new(""), Vec::new(), true)
                .refusing_links_to([home.to_path_buf()].into_iter());
            cache.link_cap = LinkCap { entries, bytes };
            cache
                .path(&root, &mut |_, _, _| {})
                .map_err(|e| e.to_string())
        };
        // Only what the link adds counts.
        let whole = digest(3, 30, &dir.join("none")).unwrap();
        for (entries, bytes) in [(2, 30), (3, 29)] {
            let error = digest(entries, bytes, &dir.join("none")).unwrap_err();
            assert!(error.contains("root/big: links to"), "{error}");
        }
        // A home below or at the target is refused; one beside it is not.
        assert_eq!(digest(3, 30, &dir.join("user")).unwrap(), whole);
        assert!(digest(3, 30, &big).is_err());
        std::fs::remove_file(root.join("big")).unwrap();
        symlink(dir.join("user"), root.join("up")).unwrap();
        let error = digest(99, 999, &big).unwrap_err();
        assert!(error.contains("root/up: links to"), "{error}");

        // A directory nothing can reach is recorded; one that still opens
        // files by name could hide a change.
        let open = digest(99, 999, &root).unwrap();
        let mode = |mode| {
            std::fs::set_permissions(&big, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(0o000);
        let closed = std::fs::read_dir(&big)
            .is_err()
            .then(|| digest(99, 999, &root));
        mode(0o111);
        let by_name = std::fs::read_dir(&big)
            .is_err()
            .then(|| digest(99, 999, &root));
        mode(0o755);
        // Root reads both, so there is nothing to check.
        if let (Some(closed), Some(by_name)) = (closed, by_name) {
            assert_ne!(closed.unwrap(), open);
            let error = by_name.unwrap_err();
            assert!(error.contains("root/up/big: "), "{error}");
        }
    }

    #[test]
    fn test_directory_as_a_file_input_and_error_paths() {
        let dir = scratch("dir-as-file");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let mut cache = StatCache::load(Path::new(""), Vec::new(), true);
        assert!(cache.file(&dir.join("sub")).unwrap().is_none());
        assert_ne!(
            cache.path(&dir.join("sub"), &mut |_, _, _| {}).unwrap(),
            ABSENT
        );
        #[cfg(unix)]
        {
            let looped = dir.join("sub/looped");
            std::os::unix::fs::symlink("looped", &looped).unwrap();
            let error = cache.path(&dir, &mut |_, _, _| {}).unwrap_err().to_string();
            assert!(
                error.starts_with(&format!("{}: ", looped.display())),
                "{error}"
            );
        }
    }

    #[test]
    fn test_path_through_file_is_absent() {
        // A linked worktree's `.git` is a file, so a script's
        // `rerun-if-changed=../.git/HEAD` stats through a regular file
        // (ENOTDIR): keyed as absent, exactly like a missing path.
        let dir = scratch("enotdir");
        std::fs::write(dir.join(".git"), b"gitdir: /elsewhere\n").unwrap();
        let sentinel = touch(&dir.join("clock")).unwrap();
        let mut cache = StatCache::load(&dir.join("statcache"), vec![sentinel], false);
        let through = cache
            .path(&dir.join(".git/HEAD"), &mut |_, _, _| {})
            .unwrap();
        let missing = cache
            .path(&dir.join("missing/HEAD"), &mut |_, _, _| {})
            .unwrap();
        assert_eq!(through, missing);
        assert!(cache.file(&dir.join(".git/HEAD")).unwrap().is_none());
    }

    #[test]
    fn test_statcache_dir_digest() {
        let dir = scratch("dir-digest");
        let sub = dir.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("a.txt"), b"hello").unwrap();
        let cache_path = dir.join("statcache");
        let sentinel = touch(&dir.join("clock")).unwrap();

        let mut cache = StatCache::load(&cache_path, vec![sentinel], false);
        assert!(cache.dir_digest(&dir.join("missing")).unwrap().is_none());
        assert!(cache.dir_digest(&sub.join("a.txt")).unwrap().is_none());
        let first = cache.dir_digest(&sub).unwrap().unwrap();
        assert_eq!(cache.hashed, 1);
        cache.save().unwrap();

        // Racy directory is rehashed.
        let mut cache = StatCache::load(&cache_path, vec![sentinel], false);
        assert_eq!(cache.dir_digest(&sub).unwrap().unwrap(), first);
        assert_eq!(cache.hashed, 1);

        // Settled directory hits cache.
        let later = Sentinel {
            mtime_ns: sentinel.mtime_ns + 5 * MARGIN_NS,
            ..sentinel
        };
        let mut cache = StatCache::load(&cache_path, vec![later], false);
        assert_eq!(cache.dir_digest(&sub).unwrap().unwrap(), first);
        cache.save().unwrap();
        let mut cache = StatCache::load(&cache_path, vec![later], false);
        assert_eq!(cache.dir_digest(&sub).unwrap().unwrap(), first);
        assert_eq!(cache.hashed, 0);

        // Adding a file updates directory mtime and invalidates digest.
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(sub.join("b.txt"), b"world").unwrap();
        let mut cache = StatCache::load(&cache_path, vec![later], false);
        let second = cache.dir_digest(&sub).unwrap().unwrap();
        assert_ne!(first, second);
        assert_eq!(cache.hashed, 1);
    }

    enum MockReply {
        Blob(String),
        None,
        Err,
        MutateAndReturn(String),
    }

    struct MockWarmHasher {
        calls: std::sync::atomic::AtomicUsize,
        reply: MockReply,
    }

    impl MockWarmHasher {
        fn new(reply: MockReply) -> Arc<Self> {
            Arc::new(Self {
                calls: std::sync::atomic::AtomicUsize::new(0),
                reply,
            })
        }

        fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl WarmFileHasher for MockWarmHasher {
        fn hash_file(&self, _workdir: &Path, path: &Path) -> xqua_os::Result<Option<String>> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match &self.reply {
                MockReply::Blob(blob) => Ok(Some(blob.clone())),
                MockReply::None => Ok(None),
                MockReply::Err => Err(xqua_os::Error::operational("watch.io", "mock error")),
                MockReply::MutateAndReturn(blob) => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    std::fs::write(path, b"mutated-contents").unwrap();
                    Ok(Some(blob.clone()))
                }
            }
        }
    }

    #[test]
    fn test_statcache_warm_hasher_dev_miss_and_settled_hit() {
        let dir = scratch("warm-dev");
        let file = dir.join("a.rs");
        std::fs::write(&file, b"one").unwrap();
        let cache_path = dir.join("statcache");
        let sentinel = touch(&dir.join("clock")).unwrap();
        let later = Sentinel {
            mtime_ns: sentinel.mtime_ns + 5 * MARGIN_NS,
            ..sentinel
        };
        let hasher = MockWarmHasher::new(MockReply::Blob("warm-blob-1".to_string()));
        let mut cache = StatCache::load(&cache_path, vec![later], false)
            .with_warm_hasher(dir.clone(), Some(hasher.clone()));
        let first = cache.file(&file).unwrap().unwrap();
        assert_eq!(first.blob, "warm-blob-1");
        assert_eq!(hasher.calls(), 1);
        assert_eq!(cache.hashed, 0);
        assert!(cache.dirty);
        cache.save().unwrap();

        let mut cache = StatCache::load(&cache_path, vec![later], false)
            .with_warm_hasher(dir.clone(), Some(hasher.clone()));
        let second = cache.file(&file).unwrap().unwrap();
        assert_eq!(second.blob, "warm-blob-1");
        assert_eq!(
            hasher.calls(),
            1,
            "settled local hit must not query warm hasher"
        );
        assert_eq!(cache.hashed, 0);
    }

    #[test]
    fn test_statcache_warm_hasher_bypass_in_gate_mode() {
        let dir = scratch("warm-gate");
        let file = dir.join("a.rs");
        std::fs::write(&file, b"one").unwrap();
        let cache_path = dir.join("statcache");
        let sentinel = touch(&dir.join("clock")).unwrap();
        let later = Sentinel {
            mtime_ns: sentinel.mtime_ns + 5 * MARGIN_NS,
            ..sentinel
        };
        let hasher = MockWarmHasher::new(MockReply::Blob("wrong-warm-blob".to_string()));
        let mut gate = StatCache::load(&cache_path, vec![later], true)
            .with_warm_hasher(dir.clone(), Some(hasher.clone()));
        let res = gate.file(&file).unwrap().unwrap();
        assert_ne!(res.blob, "wrong-warm-blob");
        assert_eq!(hasher.calls(), 0);
        assert_eq!(gate.hashed, 1);
        assert!(!gate.dirty);
    }

    #[test]
    fn test_statcache_warm_hasher_fallback_on_none_and_err() {
        let dir = scratch("warm-fallback");
        let file = dir.join("a.rs");
        std::fs::write(&file, b"one").unwrap();
        let cache_path = dir.join("statcache");
        let sentinel = touch(&dir.join("clock")).unwrap();

        let none_hasher = MockWarmHasher::new(MockReply::None);
        let mut cache = StatCache::load(&cache_path, vec![sentinel], false)
            .with_warm_hasher(dir.clone(), Some(none_hasher.clone()));
        let from_none = cache.file(&file).unwrap().unwrap();
        assert_eq!(none_hasher.calls(), 1);
        assert_eq!(cache.hashed, 1);

        let err_hasher = MockWarmHasher::new(MockReply::Err);
        let mut cache = StatCache::load(&cache_path, vec![sentinel], false)
            .with_warm_hasher(dir.clone(), Some(err_hasher.clone()));
        let from_err = cache.file(&file).unwrap().unwrap();
        assert_eq!(err_hasher.calls(), 1);
        assert_eq!(cache.hashed, 1);
        assert_eq!(from_none.blob, from_err.blob);
    }

    #[test]
    fn test_statcache_warm_hasher_skips_caching_when_stat_changes() {
        let dir = scratch("warm-race");
        let file = dir.join("a.rs");
        std::fs::write(&file, b"one").unwrap();
        let cache_path = dir.join("statcache");
        let sentinel = touch(&dir.join("clock")).unwrap();
        let later = Sentinel {
            mtime_ns: sentinel.mtime_ns + 5 * MARGIN_NS,
            ..sentinel
        };
        let hasher = MockWarmHasher::new(MockReply::MutateAndReturn("stale-blob".to_string()));
        let mut cache = StatCache::load(&cache_path, vec![later], false)
            .with_warm_hasher(dir.clone(), Some(hasher.clone()));
        let res = cache.file(&file).unwrap().unwrap();
        assert_eq!(res.blob, "stale-blob");
        assert_eq!(hasher.calls(), 1);
        assert!(cache.entries.is_empty());
        assert!(!cache.dirty);
    }

    #[test]
    fn test_statcache_boot_id_persists_and_invalidates_on_reboot() {
        let dir = scratch("boot-id");
        let file = dir.join("a.rs");
        std::fs::write(&file, b"one").unwrap();
        let cache_path = dir.join("statcache");
        let sentinel = touch(&dir.join("clock")).unwrap();
        let later = Sentinel {
            mtime_ns: sentinel.mtime_ns + 5 * MARGIN_NS,
            ..sentinel
        };
        let boot1 = xqua_os::BootId::parse("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0").unwrap();
        let boot2 = xqua_os::BootId::parse("1f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0").unwrap();

        let mut cache = StatCache::load_with_boot(&cache_path, vec![later], false, Some(boot1));
        assert!(cache.file(&file).unwrap().is_some());
        assert_eq!(cache.hashed, 1);
        cache.save().unwrap();
        assert!(cache_path.with_extension("boot").exists());

        // Same boot hits without re-hashing.
        let mut same_boot = StatCache::load_with_boot(&cache_path, vec![later], false, Some(boot1));
        assert!(same_boot.file(&file).unwrap().is_some());
        assert_eq!(same_boot.hashed, 0);

        // Changed boot discards stale statcache entries.
        let mut next_boot = StatCache::load_with_boot(&cache_path, vec![later], false, Some(boot2));
        assert!(next_boot.file(&file).unwrap().is_some());
        assert_eq!(next_boot.hashed, 1);

        // Missing .boot marker also discards stale entries.
        std::fs::remove_file(cache_path.with_extension("boot")).unwrap();
        let mut no_marker = StatCache::load_with_boot(&cache_path, vec![later], false, Some(boot1));
        assert!(no_marker.file(&file).unwrap().is_some());
        assert_eq!(no_marker.hashed, 1);
    }

    #[test]
    fn test_statcache_slab_roundtrip_legacy_json_fallback_and_corrupt() {
        let dir = scratch("slab-compat");
        let file = dir.join("a.rs");
        std::fs::write(&file, b"one").unwrap();
        let cache_path = dir.join("statcache");
        let sentinel = touch(&dir.join("clock")).unwrap();
        let later = Sentinel {
            mtime_ns: sentinel.mtime_ns + 5 * MARGIN_NS,
            ..sentinel
        };
        let boot1 = xqua_os::BootId::parse("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0").unwrap();

        let mut cache = StatCache::load_with_boot(&cache_path, vec![later], false, Some(boot1));
        assert!(cache.file(&file).unwrap().is_some());
        cache.save().unwrap();

        // Saved file uses XQSB slab magic.
        let saved = std::fs::read(&cache_path).unwrap();
        assert!(saved.starts_with(&xqua_cas::slab::SLAB_MAGIC));

        // Corrupt slab degrades to empty StatCache cleanly.
        let mut corrupt = saved.clone();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xFF;
        std::fs::write(&cache_path, &corrupt).unwrap();
        let mut degraded = StatCache::load_with_boot(&cache_path, vec![later], false, Some(boot1));
        assert!(degraded.entries.is_empty());
        assert!(degraded.file(&file).unwrap().is_some());
        assert_eq!(degraded.hashed, 1);

        // Legacy JSON format still loads cleanly.
        std::fs::write(&cache_path, keys::canon(&degraded.entries)).unwrap();
        let mut legacy = StatCache::load_with_boot(&cache_path, vec![later], false, Some(boot1));
        assert_eq!(legacy.entries.len(), 1);
        assert!(legacy.file(&file).unwrap().is_some());
        assert_eq!(legacy.hashed, 0);
    }
}
