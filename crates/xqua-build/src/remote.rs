//! Network-free remote action cache trait seam.

use xqua_cas::{BlobKey, TreeHash};
use xqua_os::Result;

/// Kind of content-addressed or keyed object in remote CAS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteObjKind {
    Blob,
    Tree,
    Record,
}

/// Reference to an object in remote CAS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteObjRef {
    pub kind: RemoteObjKind,
    pub key: String,
}

/// Network-free action cache interface implemented by `xqua-cli` over `xqua-remote`.
pub trait RemoteActionStore: Send + Sync {
    fn sanitized_url(&self) -> String;
    fn can_read(&self) -> bool;
    fn can_write(&self) -> bool;
    fn is_required(&self) -> bool;
    fn find_missing(&self, refs: &[RemoteObjRef]) -> Result<Vec<RemoteObjRef>>;
    fn get_blob(&self, key: &BlobKey) -> Result<Option<Vec<u8>>>;
    fn put_blob(&self, key: &BlobKey, bytes: &[u8]) -> Result<()>;
    fn get_tree(&self, key: &TreeHash) -> Result<Option<Vec<u8>>>;
    fn put_tree(&self, key: &TreeHash, bytes: &[u8]) -> Result<()>;
    fn get_record(&self, key: &str) -> Result<Option<Vec<u8>>>;
    fn put_record(&self, key: &str, payload: &[u8]) -> Result<()>;
    /// Overwrite a record that this binary refused. A store may keep an entry
    /// that `payload` cannot stand in for; returns whether it was replaced.
    fn replace_record(&self, key: &str, payload: &[u8]) -> Result<bool> {
        self.put_record(key, payload).map(|()| true)
    }
    fn record_hit(&self, bytes_down: u64);
    fn record_push(&self, bytes_up: u64);
    fn record_warning(&self, code: &str, message: &str);
}
