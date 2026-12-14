//! `file://` remote CAS transport backed by the lock-free `ObjectStore`.

use std::path::PathBuf;

use xqua_cas::{BlobKey, TreeHash};
use xqua_os::{Error, Result};

use crate::{
    ClientConfig, ObjectRef, RemoteCapabilities, RemoteCas, RemoteUrl, SharedKind,
    frame::SharedUnitEnvelope,
    store::{ObjectStore, find_missing_in_store},
};

/// Local or mounted filesystem mirror transport (`file:///abs/path`).
pub struct FileTransport {
    store: ObjectStore,
    max_blob_bytes: u64,
}

impl FileTransport {
    /// Open a `file://` transport rooted at `root`.
    pub fn new(root: PathBuf, config: &ClientConfig) -> Self {
        Self {
            store: ObjectStore::new(root),
            max_blob_bytes: config.max_blob_bytes,
        }
    }
}

impl RemoteCas for FileTransport {
    fn transport_name(&self) -> &'static str {
        "file"
    }

    fn sanitized_url(&self) -> String {
        RemoteUrl::File {
            root: self.store.root().to_path_buf(),
        }
        .sanitized()
    }

    fn health(&self) -> Result<RemoteCapabilities> {
        let meta = self.store.check_root_dir()?;
        if !meta.is_dir {
            return Err(Error::operational(
                "remote.transport",
                format!(
                    "file remote path {} is not a directory",
                    self.store.root().display()
                ),
            ));
        }
        Ok(RemoteCapabilities {
            protocol: "xqua-remote-v1".to_string(),
            transport: "file".to_string(),
            capabilities: vec!["cas-v1".to_string(), "shared-v1".to_string()],
            server_version: Some(env!("CARGO_PKG_VERSION").to_string()),
            writable: Some(!meta.readonly),
        })
    }

    fn find_missing(&self, refs: &[ObjectRef]) -> Result<Vec<ObjectRef>> {
        find_missing_in_store(&self.store, refs)
    }

    fn get_blob(&self, key: &BlobKey) -> Result<Option<Vec<u8>>> {
        let Some(bytes) = self.store.get_blob(key)? else {
            return Ok(None);
        };
        if bytes.len() as u64 > self.max_blob_bytes {
            return Err(Error::operational(
                "remote.body_too_large",
                format!("blob exceeds {} byte cap", self.max_blob_bytes),
            ));
        }
        Ok(Some(bytes))
    }

    fn put_blob(&self, key: &BlobKey, bytes: &[u8]) -> Result<()> {
        if bytes.len() as u64 > self.max_blob_bytes {
            return Err(Error::operational(
                "remote.body_too_large",
                format!("blob exceeds {} byte cap", self.max_blob_bytes),
            ));
        }
        let _ = self.store.put_blob(key, bytes)?;
        Ok(())
    }

    fn get_tree(&self, key: &TreeHash) -> Result<Option<Vec<u8>>> {
        self.store.get_tree(key)
    }

    fn put_tree(&self, key: &TreeHash, bytes: &[u8]) -> Result<()> {
        let _ = self.store.put_tree(key, bytes)?;
        Ok(())
    }

    fn get_record(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.store.get_record(key)
    }

    fn put_record(&self, key: &str, payload: &[u8]) -> Result<()> {
        let _ = self.store.put_record(key, payload)?;
        Ok(())
    }

    fn list_shared(&self, kind: SharedKind, pre: &str) -> Result<Vec<String>> {
        self.store.list_shared(kind, pre)
    }

    fn get_shared(
        &self,
        kind: SharedKind,
        pre: &str,
        key: &str,
    ) -> Result<Option<SharedUnitEnvelope>> {
        self.store.get_shared(kind, pre, key)
    }

    fn put_shared(&self, envelope: &SharedUnitEnvelope) -> Result<()> {
        let _ = self.store.put_shared(envelope)?;
        Ok(())
    }
}
