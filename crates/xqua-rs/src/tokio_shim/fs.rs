use std::{
    io::{self, ErrorKind},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use crate::{
    executor::SimHandle,
    fs::{SimFileMeta, VirtualFile, VirtualFs},
    node::NodeId,
    plugin::current_node_id,
};

fn not_connected() -> io::Error {
    io::Error::new(
        ErrorKind::NotConnected,
        "no active xqua-rs simulation runtime context",
    )
}

fn require_fs() -> io::Result<(crate::fs::SimEphemeralFs, NodeId)> {
    let handle = SimHandle::try_current().map_err(|_| not_connected())?;
    let node = current_node_id().ok_or_else(not_connected)?;
    Ok((handle.fs().as_ref().clone(), node))
}

pub struct File {
    inner: Arc<dyn VirtualFile>,
    pos: AtomicU64,
}

impl File {
    pub async fn open(path: &str) -> io::Result<Self> {
        let (fs, node) = require_fs()?;
        let inner = fs.open_read(&node, path)?;
        Ok(Self {
            inner,
            pos: AtomicU64::new(0),
        })
    }

    pub async fn create(path: &str) -> io::Result<Self> {
        let (fs, node) = require_fs()?;
        let inner = fs.create(&node, path)?;
        Ok(Self {
            inner,
            pos: AtomicU64::new(0),
        })
    }

    pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let pos = self.pos.load(Ordering::SeqCst);
        let n = self.inner.read_at(buf, pos)?;
        self.pos.fetch_add(n as u64, Ordering::SeqCst);
        Ok(n)
    }

    pub async fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<()> {
        self.inner.write_all_at(buf, offset)
    }

    pub async fn sync_all(&self) -> io::Result<()> {
        self.inner.sync_all()
    }
}

pub async fn read(path: &str) -> io::Result<Vec<u8>> {
    let (fs, node) = require_fs()?;
    fs.read(&node, path)
}

pub async fn write(path: &str, data: &[u8]) -> io::Result<()> {
    let (fs, node) = require_fs()?;
    fs.write(&node, path, data)
}

pub async fn metadata(path: &str) -> io::Result<SimFileMeta> {
    let (fs, node) = require_fs()?;
    fs.metadata(&node, path)
}
