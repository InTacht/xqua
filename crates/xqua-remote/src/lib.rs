#![forbid(unsafe_code)]
//! Four-transport zero-trust Remote CAS client (`file://`, `https://`, `s3://`, `ssh://`)
//! and pure-Rust self-hostable `xqua server` (HTTP/1.1 + `--stdio`).

pub mod file;
pub mod frame;
pub mod http;
pub mod s3;
pub mod secret;
pub mod server;
pub mod ssh;
pub mod stdio;
pub mod store;
pub mod url;

use std::{path::PathBuf, sync::Arc, time::Duration};

pub use file::FileTransport;
pub use frame::{
    DEFAULT_MAX_BLOB_BYTES, DOMAIN_SHARED_ENVELOPE, MAX_BATCH_KEYS, MAX_RECORD_BYTES,
    MAX_SHARED_CANDIDATES, MAX_SHARED_ENVELOPE_BYTES, MAX_TREE_BYTES, RECORD_FRAME_HEADER_LEN,
    RECORD_FRAME_MAGIC, SharedUnitEnvelope, SharedUnitEnvelopeBody, build_shared_envelope,
    decode_record_frame, encode_record_frame, validate_record_key, validate_record_payload,
    verify_shared_envelope,
};
pub use http::HttpTransport;
pub use s3::{
    S3Transport, SignedV4, format_amz_timestamps, parse_s3_shared_listing, sign_v4_request,
};
pub use secret::{RedactedSecret, constant_time_secrets_eq, constant_time_token_eq};
use serde::{Deserialize, Serialize};
pub use server::{
    DEFAULT_SERVER_MAX_BYTES, DEFAULT_SERVER_MAX_CONNECTIONS, MAX_FIND_MISSING_BODY_BYTES,
    MAX_HTTP_HEADERS_BYTES, MAX_HTTP_HEADERS_COUNT, MAX_HTTP_REQUEST_LINE_BYTES, ServerConfig,
    ServerHandle, ServerStats, start_server,
};
pub use ssh::{SshTransport, build_ssh_args};
pub use stdio::{MAX_STDIO_HEADER_BYTES, serve_stdio};
pub use store::{
    IndexStats, IndexedKind, IndexedObject, InflightReadGuard, ObjectStore, PutOutcome,
    STALE_PART_MAX_AGE_SECS, StorageIndex, TempPathGuard,
};
pub use url::{RemoteUrl, has_embedded_credentials, is_loopback, normalize_http_prefix, parse_url};
use xqua_cas::{BlobKey, TreeHash};
use xqua_os::{Error, Result};

/// Content-addressed object kind exchanged over remote CAS.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ObjectKind {
    Blob,
    Tree,
    Record,
}

impl ObjectKind {
    /// Directory plural name under `v1/`.
    pub fn plural(self) -> &'static str {
        match self {
            ObjectKind::Blob => "blobs",
            ObjectKind::Tree => "trees",
            ObjectKind::Record => "records",
        }
    }
}

/// Shared build unit kind (`compile` or `run`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SharedKind {
    Compile,
    Run,
}

impl SharedKind {
    /// Wire and storage directory label (`"compile"` or `"run"`).
    pub fn as_str(self) -> &'static str {
        match self {
            SharedKind::Compile => "compile",
            SharedKind::Run => "run",
        }
    }
}

/// Reference to a single CAS object (`kind` + 64-hex `key`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ObjectRef {
    pub kind: ObjectKind,
    pub key: String,
}

/// Capabilities reported by a remote CAS endpoint (`health`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteCapabilities {
    pub protocol: String,
    pub transport: String,
    pub capabilities: Vec<String>,
    pub server_version: Option<String>,
    pub writable: Option<bool>,
}

/// Client transport configuration decoupled from `xqua-home`.
#[derive(Clone, Debug)]
pub struct ClientConfig {
    pub allow_insecure_http: bool,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub request_timeout: Duration,
    pub retries: u32,
    pub max_blob_bytes: u64,
    pub max_concurrency: usize,
    pub s3_path_style: bool,
    pub token: Option<RedactedSecret>,
    pub s3_endpoint: Option<String>,
    pub aws_region: Option<String>,
    pub aws_access_key_id: Option<String>,
    pub aws_secret_access_key: Option<RedactedSecret>,
    pub aws_session_token: Option<RedactedSecret>,
    pub ssh_bin: Option<PathBuf>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            allow_insecure_http: false,
            connect_timeout: Duration::from_secs(10),
            read_timeout: Duration::from_secs(30),
            request_timeout: Duration::from_secs(120),
            retries: 3,
            max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
            max_concurrency: 8,
            s3_path_style: false,
            token: None,
            s3_endpoint: None,
            aws_region: None,
            aws_access_key_id: None,
            aws_secret_access_key: None,
            aws_session_token: None,
            ssh_bin: None,
        }
    }
}

/// Unified zero-trust remote CAS transport interface.
pub trait RemoteCas: Send + Sync {
    fn transport_name(&self) -> &'static str;
    fn sanitized_url(&self) -> String;
    fn health(&self) -> Result<RemoteCapabilities>;
    fn find_missing(&self, refs: &[ObjectRef]) -> Result<Vec<ObjectRef>>;
    fn get_blob(&self, key: &BlobKey) -> Result<Option<Vec<u8>>>;
    fn put_blob(&self, key: &BlobKey, bytes: &[u8]) -> Result<()>;
    fn get_tree(&self, key: &TreeHash) -> Result<Option<Vec<u8>>>;
    fn put_tree(&self, key: &TreeHash, bytes: &[u8]) -> Result<()>;
    fn get_record(&self, key: &str) -> Result<Option<Vec<u8>>>;
    fn put_record(&self, key: &str, payload: &[u8]) -> Result<()>;
    fn list_shared(&self, kind: SharedKind, pre: &str) -> Result<Vec<String>>;
    fn get_shared(
        &self,
        kind: SharedKind,
        pre: &str,
        key: &str,
    ) -> Result<Option<SharedUnitEnvelope>>;
    fn put_shared(&self, envelope: &SharedUnitEnvelope) -> Result<()>;
}

/// Lazily construct a [`RemoteCas`] client from a validated [`RemoteUrl`] and [`ClientConfig`].
pub fn open(url: &RemoteUrl, config: ClientConfig) -> Result<Arc<dyn RemoteCas>> {
    match url {
        RemoteUrl::File { root } => Ok(Arc::new(FileTransport::new(root.clone(), &config))),
        RemoteUrl::Http {
            tls,
            host,
            port,
            prefix,
        } => {
            if !tls && !is_loopback(host) && !config.allow_insecure_http {
                return Err(Error::operational(
                    "remote.tls_required",
                    format!("non-loopback http://{host} requires allow_insecure_http = true"),
                ));
            }
            Ok(Arc::new(HttpTransport::new(
                *tls,
                host.clone(),
                *port,
                prefix.clone(),
                config,
            )?))
        }
        RemoteUrl::S3 { bucket, prefix } => Ok(Arc::new(S3Transport::new(
            bucket.clone(),
            prefix.clone(),
            config,
        )?)),
        RemoteUrl::Ssh {
            user,
            host,
            port,
            path,
        } => Ok(Arc::new(SshTransport::new(
            user.clone(),
            host.clone(),
            *port,
            path.clone(),
            config,
        ))),
    }
}
