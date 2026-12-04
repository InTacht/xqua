use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, ErrorKind},
    sync::{Arc, Mutex},
};

use crate::node::NodeId;

pub const MAX_EPHEMERAL_FILE_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_EPHEMERAL_NODE_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SimFileMeta {
    pub len: u64,
    pub is_dir: bool,
    pub readonly: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EphemeralFsPolicy {
    #[default]
    WipeAllOnKill,
    RevertUnsyncedOnKill,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EphemeralFsConfig {
    pub policy: EphemeralFsPolicy,
}

pub trait VirtualFile: Send + Sync + std::fmt::Debug {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize>;
    fn write_all_at(&self, buf: &[u8], offset: u64) -> io::Result<()>;
    fn set_len(&self, size: u64) -> io::Result<()>;
    fn sync_all(&self) -> io::Result<()>;
    fn sync_data(&self) -> io::Result<()>;
    fn metadata(&self) -> io::Result<SimFileMeta>;
}

pub trait VirtualFs: Send + Sync + std::fmt::Debug {
    fn create(&self, node: &NodeId, path: &str) -> io::Result<Arc<dyn VirtualFile>>;
    fn open_read(&self, node: &NodeId, path: &str) -> io::Result<Arc<dyn VirtualFile>>;
    fn open_rw(
        &self,
        node: &NodeId,
        path: &str,
        create: bool,
        truncate: bool,
    ) -> io::Result<Arc<dyn VirtualFile>>;
    fn read(&self, node: &NodeId, path: &str) -> io::Result<Vec<u8>>;
    fn remove_file(&self, node: &NodeId, path: &str) -> io::Result<()>;
    fn rename(&self, node: &NodeId, from: &str, to: &str) -> io::Result<()>;
    fn metadata(&self, node: &NodeId, path: &str) -> io::Result<SimFileMeta>;
}

struct FileEntry {
    current_path: String,
    last_synced_path: Option<String>,
    synced_bytes: Vec<u8>,
    dirty_bytes: Vec<u8>,
    dirty: bool,
    never_synced: bool,
}

struct NodeFs {
    alive: bool,
    generation: u64,
    files: BTreeMap<String, Arc<Mutex<FileEntry>>>,
    synced_table: BTreeMap<String, Vec<u8>>,
    dirs: BTreeSet<String>,
}

struct FsInner {
    policy: EphemeralFsPolicy,
    nodes: BTreeMap<NodeId, NodeFs>,
}

#[derive(Clone)]
pub struct SimEphemeralFs {
    inner: Arc<Mutex<FsInner>>,
}

impl std::fmt::Debug for SimEphemeralFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inner = self.inner.lock().expect("fs");
        f.debug_struct("SimEphemeralFs")
            .field("policy", &inner.policy)
            .field("nodes", &inner.nodes.len())
            .finish()
    }
}

impl SimEphemeralFs {
    pub fn new(config: EphemeralFsConfig) -> Self {
        Self {
            inner: Arc::new(Mutex::new(FsInner {
                policy: config.policy,
                nodes: BTreeMap::new(),
            })),
        }
    }

    pub fn on_node_create(&self, node: &NodeId, generation: u64) {
        let mut inner = self.inner.lock().expect("fs");
        inner.nodes.insert(
            node.clone(),
            NodeFs {
                alive: true,
                generation,
                files: BTreeMap::new(),
                synced_table: BTreeMap::new(),
                dirs: BTreeSet::new(),
            },
        );
    }

    pub fn on_node_kill(&self, node: &NodeId) {
        let mut inner = self.inner.lock().expect("fs");
        let policy = inner.policy;
        if let Some(node_fs) = inner.nodes.get_mut(node) {
            apply_policy(node_fs, policy);
            node_fs.alive = false;
            node_fs.generation = node_fs.generation.saturating_add(1);
        }
    }

    pub fn on_node_restart(&self, node: &NodeId, generation: u64) {
        let mut inner = self.inner.lock().expect("fs");
        let policy = inner.policy;
        let node_fs = inner.nodes.entry(node.clone()).or_insert_with(|| NodeFs {
            alive: false,
            generation,
            files: BTreeMap::new(),
            synced_table: BTreeMap::new(),
            dirs: BTreeSet::new(),
        });
        if node_fs.alive {
            apply_policy(node_fs, policy);
        }
        node_fs.alive = true;
        node_fs.generation = generation;
    }

    pub fn on_node_exit(&self, node: &NodeId, generation: u64) {
        let mut inner = self.inner.lock().expect("fs");
        if let Some(node_fs) = inner.nodes.get_mut(node) {
            node_fs.alive = false;
            node_fs.generation = generation;
        }
    }

    pub fn write(&self, node: &NodeId, path: &str, data: &[u8]) -> io::Result<()> {
        let file = self.open_rw(node, path, true, true)?;
        file.write_all_at(data, 0)
    }

    pub fn mkdir(&self, node: &NodeId, path: &str) -> io::Result<()> {
        let path = norm_path(path)?;
        let mut inner = self.inner.lock().expect("fs");
        let node_fs = live_mut(&mut inner, node)?;
        if node_fs.files.contains_key(&path) || node_fs.dirs.contains(&path) {
            return Err(io::Error::new(ErrorKind::AlreadyExists, "path exists"));
        }
        if let Some(parent) = parent_path(&path)
            && node_fs.files.contains_key(&parent)
        {
            return Err(io::Error::new(
                ErrorKind::NotADirectory,
                "mkdir parent is a file",
            ));
        }
        node_fs.dirs.insert(path);
        Ok(())
    }

    pub fn is_dir(&self, node: &NodeId, path: &str) -> io::Result<bool> {
        let path = norm_path(path)?;
        let inner = self.inner.lock().expect("fs");
        let node_fs = live(&inner, node)?;
        if node_fs.dirs.contains(&path) {
            return Ok(true);
        }
        if node_fs.files.contains_key(&path) {
            return Ok(false);
        }
        Err(io::Error::new(ErrorKind::NotFound, "file not found"))
    }

    pub fn sync_dir(&self, node: &NodeId) -> io::Result<()> {
        let mut inner = self.inner.lock().expect("fs");
        let node_fs = live_mut(&mut inner, node)?;
        let mut next = BTreeMap::new();
        for (path, entry) in &node_fs.files {
            let mut file = entry.lock().expect("file");
            if file.never_synced {
                file.last_synced_path = None;
            } else {
                file.last_synced_path = Some(path.clone());
                next.insert(path.clone(), file.synced_bytes.clone());
            }
        }
        node_fs.synced_table = next;
        Ok(())
    }

    fn open_handle(
        &self,
        node: &NodeId,
        path: &str,
        create: bool,
        truncate: bool,
        readonly: bool,
    ) -> io::Result<Arc<dyn VirtualFile>> {
        let path = norm_path(path)?;
        let mut inner = self.inner.lock().expect("fs");
        let node_fs = live_mut(&mut inner, node)?;
        if node_fs.dirs.contains(&path) {
            if create || truncate || !readonly {
                return Err(io::Error::new(
                    ErrorKind::IsADirectory,
                    "path is a directory",
                ));
            }
            let generation = node_fs.generation;
            drop(inner);
            return Ok(Arc::new(DirMarker {
                fs: self.clone(),
                node: node.clone(),
                generation,
                readonly: true,
            }));
        }
        if !node_fs.files.contains_key(&path) {
            if !create || readonly {
                return Err(io::Error::new(ErrorKind::NotFound, "file not found"));
            }
            node_fs.files.insert(
                path.clone(),
                Arc::new(Mutex::new(FileEntry {
                    current_path: path.clone(),
                    last_synced_path: None,
                    synced_bytes: Vec::new(),
                    dirty_bytes: Vec::new(),
                    dirty: true,
                    never_synced: true,
                })),
            );
        } else if truncate
            && !readonly
            && let Some(entry) = node_fs.files.get(&path)
        {
            let mut file = entry.lock().expect("file");
            file.dirty_bytes.clear();
            file.dirty = true;
            file.current_path = path.clone();
        }
        let entry = Arc::clone(node_fs.files.get(&path).expect("file inserted"));
        let generation = node_fs.generation;
        drop(inner);
        Ok(Arc::new(SimEphemeralFile {
            fs: self.clone(),
            node: node.clone(),
            generation,
            entry,
            readonly,
        }))
    }
}

impl VirtualFs for SimEphemeralFs {
    fn create(&self, node: &NodeId, path: &str) -> io::Result<Arc<dyn VirtualFile>> {
        self.open_handle(node, path, true, true, false)
    }

    fn open_read(&self, node: &NodeId, path: &str) -> io::Result<Arc<dyn VirtualFile>> {
        self.open_handle(node, path, false, false, true)
    }

    fn open_rw(
        &self,
        node: &NodeId,
        path: &str,
        create: bool,
        truncate: bool,
    ) -> io::Result<Arc<dyn VirtualFile>> {
        self.open_handle(node, path, create, truncate, false)
    }

    fn read(&self, node: &NodeId, path: &str) -> io::Result<Vec<u8>> {
        let path = norm_path(path)?;
        let inner = self.inner.lock().expect("fs");
        let node_fs = live(&inner, node)?;
        if node_fs.dirs.contains(&path) {
            return Err(io::Error::new(
                ErrorKind::IsADirectory,
                "path is a directory",
            ));
        }
        let entry = node_fs
            .files
            .get(&path)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "file not found"))?
            .clone();
        let bytes = entry.lock().expect("file").dirty_bytes.clone();
        drop(inner);
        Ok(bytes)
    }

    fn remove_file(&self, node: &NodeId, path: &str) -> io::Result<()> {
        let path = norm_path(path)?;
        let mut inner = self.inner.lock().expect("fs");
        let node_fs = live_mut(&mut inner, node)?;
        if node_fs.dirs.contains(&path) {
            return Err(io::Error::new(
                ErrorKind::IsADirectory,
                "path is a directory",
            ));
        }
        if node_fs.files.remove(&path).is_none() {
            return Err(io::Error::new(ErrorKind::NotFound, "file not found"));
        }
        Ok(())
    }

    fn rename(&self, node: &NodeId, from: &str, to: &str) -> io::Result<()> {
        let from = norm_path(from)?;
        let to = norm_path(to)?;
        let mut inner = self.inner.lock().expect("fs");
        let node_fs = live_mut(&mut inner, node)?;
        let from_dir = node_fs.dirs.contains(&from);
        let to_dir = node_fs.dirs.contains(&to);
        let from_file = node_fs.files.contains_key(&from);
        let to_file = node_fs.files.contains_key(&to);
        if !from_dir && !from_file {
            return Err(io::Error::new(ErrorKind::NotFound, "file not found"));
        }
        if from_dir && to_file {
            return Err(io::Error::new(
                ErrorKind::NotADirectory,
                "rename dir onto file",
            ));
        }
        if from_dir && to_dir {
            return Err(io::Error::new(
                ErrorKind::IsADirectory,
                "rename onto directory",
            ));
        }
        if from_file && to_dir {
            return Err(io::Error::new(
                ErrorKind::IsADirectory,
                "rename file onto directory",
            ));
        }
        if from_dir {
            node_fs.dirs.remove(&from);
            node_fs.dirs.insert(to);
            return Ok(());
        }
        let Some(entry) = node_fs.files.remove(&from) else {
            return Err(io::Error::new(ErrorKind::NotFound, "file not found"));
        };
        {
            let mut file = entry.lock().expect("file");
            let prior_present = file
                .last_synced_path
                .as_ref()
                .is_some_and(|path| node_fs.synced_table.contains_key(path));
            if (node_fs.synced_table.contains_key(&from) || prior_present) && !prior_present {
                file.last_synced_path = Some(from);
            }
            file.current_path = to.clone();
        }
        node_fs.files.remove(&to);
        node_fs.files.insert(to, entry);
        Ok(())
    }

    fn metadata(&self, node: &NodeId, path: &str) -> io::Result<SimFileMeta> {
        let path = norm_path(path)?;
        let inner = self.inner.lock().expect("fs");
        let node_fs = live(&inner, node)?;
        if node_fs.dirs.contains(&path) {
            return Ok(SimFileMeta {
                len: 0,
                is_dir: true,
                readonly: false,
            });
        }
        let entry = node_fs
            .files
            .get(&path)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "file not found"))?
            .clone();
        let len = entry.lock().expect("file").dirty_bytes.len() as u64;
        drop(inner);
        Ok(SimFileMeta {
            len,
            is_dir: false,
            readonly: false,
        })
    }
}

fn live<'a>(inner: &'a FsInner, node: &NodeId) -> io::Result<&'a NodeFs> {
    let Some(node_fs) = inner.nodes.get(node) else {
        return Err(io::Error::other("ephemeral fs node not live"));
    };
    if !node_fs.alive {
        return Err(io::Error::other("ephemeral fs node not live"));
    }
    Ok(node_fs)
}

fn live_mut<'a>(inner: &'a mut FsInner, node: &NodeId) -> io::Result<&'a mut NodeFs> {
    let Some(node_fs) = inner.nodes.get_mut(node) else {
        return Err(io::Error::other("ephemeral fs node not live"));
    };
    if !node_fs.alive {
        return Err(io::Error::other("ephemeral fs node not live"));
    }
    Ok(node_fs)
}

fn apply_policy(node_fs: &mut NodeFs, policy: EphemeralFsPolicy) {
    match policy {
        EphemeralFsPolicy::WipeAllOnKill => {
            node_fs.files.clear();
            node_fs.synced_table.clear();
            node_fs.dirs.clear();
        }
        EphemeralFsPolicy::RevertUnsyncedOnKill => {
            node_fs.files.clear();
            node_fs.dirs.clear();
            for (path, bytes) in &node_fs.synced_table {
                node_fs.files.insert(
                    path.clone(),
                    Arc::new(Mutex::new(FileEntry {
                        current_path: path.clone(),
                        last_synced_path: Some(path.clone()),
                        synced_bytes: bytes.clone(),
                        dirty_bytes: bytes.clone(),
                        dirty: false,
                        never_synced: false,
                    })),
                );
            }
        }
    }
}

fn parent_path(path: &str) -> Option<String> {
    let index = path.rfind('/')?;
    if index == 0 {
        return None;
    }
    Some(path[..index].to_string())
}

struct DirMarker {
    fs: SimEphemeralFs,
    node: NodeId,
    generation: u64,
    readonly: bool,
}

impl std::fmt::Debug for DirMarker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirMarker")
            .field("node", &self.node)
            .field("generation", &self.generation)
            .finish()
    }
}

impl DirMarker {
    fn ensure_live(&self) -> io::Result<()> {
        let inner = self.fs.inner.lock().expect("fs");
        let node_fs = inner
            .nodes
            .get(&self.node)
            .ok_or_else(|| io::Error::other("ephemeral fs node not live"))?;
        if !node_fs.alive || node_fs.generation != self.generation {
            return Err(io::Error::other("ephemeral fs node not live"));
        }
        Ok(())
    }
}

fn dir_io() -> io::Error {
    io::Error::new(ErrorKind::IsADirectory, "path is a directory")
}

impl VirtualFile for DirMarker {
    fn read_at(&self, _buf: &mut [u8], _offset: u64) -> io::Result<usize> {
        self.ensure_live()?;
        Err(dir_io())
    }

    fn write_all_at(&self, _buf: &[u8], _offset: u64) -> io::Result<()> {
        self.ensure_live()?;
        Err(dir_io())
    }

    fn set_len(&self, _size: u64) -> io::Result<()> {
        self.ensure_live()?;
        Err(dir_io())
    }

    fn sync_all(&self) -> io::Result<()> {
        self.ensure_live()?;
        Err(dir_io())
    }

    fn sync_data(&self) -> io::Result<()> {
        self.ensure_live()?;
        Err(dir_io())
    }

    fn metadata(&self) -> io::Result<SimFileMeta> {
        self.ensure_live()?;
        Ok(SimFileMeta {
            len: 0,
            is_dir: true,
            readonly: self.readonly,
        })
    }
}

fn norm_path(path: &str) -> io::Result<String> {
    if path.is_empty() || path.contains('\0') {
        return Err(io::Error::new(ErrorKind::InvalidInput, "empty path"));
    }
    let mut out = String::new();
    for part in path.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            if let Some(index) = out.rfind('/') {
                out.truncate(index);
            } else {
                out.clear();
            }
            continue;
        }
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(part);
    }
    if out.is_empty() {
        return Err(io::Error::new(ErrorKind::InvalidInput, "empty path"));
    }
    Ok(out)
}

pub struct SimEphemeralFile {
    fs: SimEphemeralFs,
    node: NodeId,
    generation: u64,
    entry: Arc<Mutex<FileEntry>>,
    readonly: bool,
}

impl std::fmt::Debug for SimEphemeralFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimEphemeralFile")
            .field("node", &self.node)
            .field("generation", &self.generation)
            .field("readonly", &self.readonly)
            .finish()
    }
}

impl SimEphemeralFile {
    fn ensure_live(&self) -> io::Result<()> {
        let inner = self.fs.inner.lock().expect("fs");
        let node_fs = inner
            .nodes
            .get(&self.node)
            .ok_or_else(|| io::Error::other("ephemeral fs node not live"))?;
        if !node_fs.alive || node_fs.generation != self.generation {
            return Err(io::Error::other("ephemeral fs node not live"));
        }
        Ok(())
    }

    fn quota_ok(&self, new_len: u64) -> io::Result<()> {
        let inner = self.fs.inner.lock().expect("fs");
        let node_fs = live(&inner, &self.node)?;
        let mut total = new_len;
        for entry in node_fs.files.values() {
            if Arc::ptr_eq(entry, &self.entry) {
                continue;
            }
            total = total.saturating_add(entry.lock().expect("file").dirty_bytes.len() as u64);
        }
        if total > MAX_EPHEMERAL_NODE_BYTES {
            return Err(io::Error::other("node quota exceeded"));
        }
        Ok(())
    }
}

impl VirtualFile for SimEphemeralFile {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        self.ensure_live()?;
        let file = self.entry.lock().expect("file");
        let start = offset as usize;
        if start >= file.dirty_bytes.len() {
            return Ok(0);
        }
        let n = buf.len().min(file.dirty_bytes.len() - start);
        buf[..n].copy_from_slice(&file.dirty_bytes[start..start + n]);
        Ok(n)
    }

    fn write_all_at(&self, buf: &[u8], offset: u64) -> io::Result<()> {
        self.ensure_live()?;
        if self.readonly {
            return Err(io::Error::new(ErrorKind::PermissionDenied, "read only"));
        }
        let end = offset.saturating_add(buf.len() as u64);
        if end > MAX_EPHEMERAL_FILE_BYTES {
            return Err(io::Error::new(ErrorKind::InvalidInput, "file exceeds cap"));
        }
        self.quota_ok(end)?;
        let mut file = self.entry.lock().expect("file");
        let end_usize = end as usize;
        if file.dirty_bytes.len() < end_usize {
            file.dirty_bytes.resize(end_usize, 0);
        }
        let start = offset as usize;
        file.dirty_bytes[start..end_usize].copy_from_slice(buf);
        file.dirty = true;
        Ok(())
    }

    fn set_len(&self, size: u64) -> io::Result<()> {
        self.ensure_live()?;
        if self.readonly {
            return Err(io::Error::new(ErrorKind::PermissionDenied, "read only"));
        }
        if size > MAX_EPHEMERAL_FILE_BYTES {
            return Err(io::Error::new(ErrorKind::InvalidInput, "file exceeds cap"));
        }
        self.quota_ok(size)?;
        let mut file = self.entry.lock().expect("file");
        file.dirty_bytes.resize(size as usize, 0);
        file.dirty = true;
        Ok(())
    }

    fn sync_all(&self) -> io::Result<()> {
        self.sync_data()
    }

    fn sync_data(&self) -> io::Result<()> {
        self.ensure_live()?;
        let mut inner = self.fs.inner.lock().expect("fs");
        let node_fs = live_mut(&mut inner, &self.node)?;
        let mut file = self.entry.lock().expect("file");
        file.synced_bytes = file.dirty_bytes.clone();
        file.dirty = false;
        file.never_synced = false;
        node_fs
            .synced_table
            .insert(file.current_path.clone(), file.synced_bytes.clone());
        if let Some(old) = file.last_synced_path.clone()
            && old != file.current_path
        {
            node_fs.synced_table.remove(&old);
        }
        file.last_synced_path = Some(file.current_path.clone());
        Ok(())
    }

    fn metadata(&self) -> io::Result<SimFileMeta> {
        self.ensure_live()?;
        let file = self.entry.lock().expect("file");
        Ok(SimFileMeta {
            len: file.dirty_bytes.len() as u64,
            is_dir: false,
            readonly: self.readonly,
        })
    }
}
