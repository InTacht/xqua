//! Network-free remote shared-unit cache trait seam.

use serde::{Deserialize, Serialize};
use xqua_cas::{
    BlobKey, TreeHash, canonical_json,
    hash::{hash_bytes, hex_encode, is_hex64},
};
use xqua_os::{Error, Result};

/// BLAKE3 domain separator for shared unit envelope digests.
pub const DOMAIN_SHARED_ENVELOPE: &str = "xqua/shared-envelope/v1";

/// Kind of shared unit stored remotely.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RemoteSharedKind {
    Compile,
    Run,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoteSharedEnvelopeBody {
    v: u32,
    kind: RemoteSharedKind,
    pre: String,
    key: String,
    entry: serde_json::Value,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    out_dir_tree: String,
    blobs: Vec<String>,
}

/// Self-verifying envelope describing one portable shared compile or run unit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteSharedEnvelope {
    pub v: u32,
    pub kind: RemoteSharedKind,
    pub pre: String,
    pub key: String,
    pub entry: serde_json::Value,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub out_dir_tree: String,
    pub blobs: Vec<String>,
    pub digest: String,
}

/// Summary statistics for remote shared-store activity during an engine run.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct RemoteRunStats {
    pub url: String,
    pub hits: usize,
    pub pushes: usize,
    pub errors: usize,
    pub bytes_down: u64,
    pub bytes_up: u64,
}

/// Network-free shared-unit cache interface implemented by `xqua-cli` over `xqua-remote`.
pub trait RemoteSharedStore: Send + Sync {
    fn sanitized_url(&self) -> String;
    fn can_read(&self) -> bool;
    fn can_write(&self) -> bool;
    fn is_required(&self) -> bool;
    fn find_missing_blobs(&self, keys: &[BlobKey]) -> Result<Vec<BlobKey>>;
    fn find_missing_trees(&self, keys: &[TreeHash]) -> Result<Vec<TreeHash>>;
    fn get_blob(&self, key: &BlobKey) -> Result<Option<Vec<u8>>>;
    fn put_blob(&self, key: &BlobKey, bytes: &[u8]) -> Result<()>;
    fn get_tree(&self, key: &TreeHash) -> Result<Option<Vec<u8>>>;
    fn put_tree(&self, key: &TreeHash, bytes: &[u8]) -> Result<()>;
    fn list_shared(&self, kind: RemoteSharedKind, pre: &str) -> Result<Vec<String>>;
    fn get_shared(
        &self,
        kind: RemoteSharedKind,
        pre: &str,
        key: &str,
    ) -> Result<Option<RemoteSharedEnvelope>>;
    fn put_shared(&self, envelope: &RemoteSharedEnvelope) -> Result<()>;
}

/// Build and BLAKE3-seal a [`RemoteSharedEnvelope`].
pub fn build_remote_shared_envelope(
    kind: RemoteSharedKind,
    pre: String,
    key: String,
    entry: serde_json::Value,
    out_dir_tree: String,
    mut blobs: Vec<String>,
) -> Result<RemoteSharedEnvelope> {
    if !is_hex64(&pre) || !is_hex64(&key) {
        return Err(Error::invariant(
            "remote.corrupt",
            "shared envelope pre and key must be 64 lowercase hex characters",
        ));
    }
    match kind {
        RemoteSharedKind::Compile if !out_dir_tree.is_empty() => {
            return Err(Error::invariant(
                "remote.corrupt",
                "compile shared envelope must have empty out_dir_tree",
            ));
        }
        RemoteSharedKind::Run if !is_hex64(&out_dir_tree) => {
            return Err(Error::invariant(
                "remote.corrupt",
                "run shared envelope must carry a 64-hex out_dir_tree",
            ));
        }
        _ => {}
    }
    blobs.sort();
    blobs.dedup();
    if blobs.iter().any(|b| !is_hex64(b)) {
        return Err(Error::invariant(
            "remote.corrupt",
            "shared envelope blobs must be 64 lowercase hex characters",
        ));
    }
    let body = RemoteSharedEnvelopeBody {
        v: 1,
        kind,
        pre: pre.clone(),
        key: key.clone(),
        entry: entry.clone(),
        out_dir_tree: out_dir_tree.clone(),
        blobs: blobs.clone(),
    };
    let digest = hex_encode(&hash_bytes(DOMAIN_SHARED_ENVELOPE, &canonical_json(&body)?));
    Ok(RemoteSharedEnvelope {
        v: 1,
        kind,
        pre,
        key,
        entry,
        out_dir_tree,
        blobs,
        digest,
    })
}

/// Verify schema, expected metadata, sorted unique blobs, and BLAKE3 digest of a [`RemoteSharedEnvelope`].
pub fn verify_remote_shared_envelope(
    env: &RemoteSharedEnvelope,
    expected_kind: RemoteSharedKind,
    expected_pre: &str,
    expected_key: &str,
) -> Result<()> {
    if env.v != 1
        || env.kind != expected_kind
        || env.pre != expected_pre
        || env.key != expected_key
        || !is_hex64(&env.pre)
        || !is_hex64(&env.key)
    {
        return Err(Error::invariant(
            "remote.corrupt",
            "shared envelope metadata mismatch",
        ));
    }
    match env.kind {
        RemoteSharedKind::Compile if !env.out_dir_tree.is_empty() => {
            return Err(Error::invariant(
                "remote.corrupt",
                "compile shared envelope must not carry out_dir_tree",
            ));
        }
        RemoteSharedKind::Run if !is_hex64(&env.out_dir_tree) => {
            return Err(Error::invariant(
                "remote.corrupt",
                "run shared envelope missing valid out_dir_tree",
            ));
        }
        _ => {}
    }
    if env.blobs.iter().any(|b| !is_hex64(b)) || !env.blobs.windows(2).all(|w| w[0] < w[1]) {
        return Err(Error::invariant(
            "remote.corrupt",
            "shared envelope blobs must be strictly sorted unique 64-hex keys",
        ));
    }
    if !is_hex64(&env.digest) {
        return Err(Error::invariant(
            "remote.corrupt",
            "shared envelope digest is not 64-hex",
        ));
    }
    let body = RemoteSharedEnvelopeBody {
        v: env.v,
        kind: env.kind,
        pre: env.pre.clone(),
        key: env.key.clone(),
        entry: env.entry.clone(),
        out_dir_tree: env.out_dir_tree.clone(),
        blobs: env.blobs.clone(),
    };
    let expected = hex_encode(&hash_bytes(DOMAIN_SHARED_ENVELOPE, &canonical_json(&body)?));
    if expected != env.digest {
        return Err(Error::invariant(
            "remote.hash_mismatch",
            format!("shared envelope {}/{} digest mismatch", env.pre, env.key),
        ));
    }
    Ok(())
}
