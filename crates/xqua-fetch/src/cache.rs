//! The mutable HTTP cache under `registry/config` and `registry/index`.
//!
//! A cached body is trusted only when its recomputed SHA-256 matches the meta
//! file; a mismatch is a miss and the meta is removed. TTLs decide freshness;
//! a stale hit revalidates with `If-None-Match`, else `If-Modified-Since`.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use xqua_cas::canonical_json;
use xqua_home::Home;
use xqua_os::{Error, FileMode, Host, Result, atomic_write};

/// Cache metadata written beside a body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheMeta {
    /// Schema version.
    pub v: u32,
    /// ETag when the server sent one.
    pub etag: Option<String>,
    /// Last-Modified when the server sent one.
    pub last_modified: Option<String>,
    /// Fetch time in Unix milliseconds.
    pub fetched_at_ms: u64,
    /// The response status that produced the body.
    pub status: u16,
    /// Lowercase hex SHA-256 of the body.
    pub body_sha256: String,
}

/// A validated cache hit.
#[derive(Clone, Debug)]
pub struct CacheHit {
    /// The body bytes.
    pub body: Vec<u8>,
    /// The parsed metadata.
    pub meta: CacheMeta,
}

/// One host's cache directory.
pub struct CacheStore<'a> {
    home: &'a Home,
    host: &'a Host<'a>,
    host_name: String,
}

impl<'a> CacheStore<'a> {
    /// Bind to a home and a registry host (lowercased, `:` replaced by `_`).
    pub fn new(home: &'a Home, host: &'a Host<'a>, host_name: &str) -> Self {
        CacheStore {
            home,
            host,
            host_name: sanitize_host(host_name),
        }
    }

    /// The config body path.
    pub fn config_path(&self) -> PathBuf {
        self.home
            .path("registry/config")
            .join(format!("{}.json", self.host_name))
    }

    /// The index body path for one index path.
    pub fn index_path(&self, index_path: &str) -> PathBuf {
        self.home
            .path("registry/index")
            .join(&self.host_name)
            .join(index_path)
    }

    /// Read and verify a cache entry. A torn body is a miss and its meta is
    /// removed.
    pub fn read(&self, body_path: &Path) -> Option<(Vec<u8>, CacheMeta)> {
        let body = self.host.fs.read(body_path).ok()?;
        let meta_path = meta_path(body_path);
        let meta_bytes = self.host.fs.read(&meta_path).ok()?;
        let meta: CacheMeta = serde_json::from_slice(&meta_bytes).ok()?;
        if meta.v != 1 || sha256_hex(&body) != meta.body_sha256 {
            let _ = self.host.fs.remove_file(&meta_path);
            return None;
        }
        Some((body, meta))
    }

    /// True when `meta` is within `ttl_secs` of `now_ms`.
    pub fn fresh(&self, meta: &CacheMeta, ttl_secs: u64, now_ms: u64) -> bool {
        now_ms.saturating_sub(meta.fetched_at_ms) < ttl_secs.saturating_mul(1000)
    }

    /// Write a body then its meta, each atomically.
    pub fn store(
        &self,
        body_path: &Path,
        body: &[u8],
        etag: Option<String>,
        last_modified: Option<String>,
        status: u16,
        fetched_at_ms: u64,
    ) -> Result<CacheMeta> {
        let meta = CacheMeta {
            v: 1,
            etag,
            last_modified,
            fetched_at_ms,
            status,
            body_sha256: sha256_hex(body),
        };
        atomic_write(
            self.host.fs,
            &self.home.cas_tmp(),
            body_path,
            body,
            FileMode::Private,
        )
        .map_err(|e| Error::from_io("registry.cache_write", e))?;
        self.host
            .fp
            .check("registry.cache.after_body")
            .map_err(Error::from_fault)?;
        let meta_bytes = canonical_json(&meta)?;
        atomic_write(
            self.host.fs,
            &self.home.cas_tmp(),
            &meta_path(body_path),
            &meta_bytes,
            FileMode::Private,
        )
        .map_err(|e| Error::from_io("registry.cache_meta_write", e))?;
        self.host
            .fp
            .check("registry.cache.after_meta")
            .map_err(Error::from_fault)?;
        Ok(meta)
    }

    /// Refresh only the timestamp after a 304.
    pub fn touch(&self, body_path: &Path, mut meta: CacheMeta, now_ms: u64) -> Result<CacheMeta> {
        meta.fetched_at_ms = now_ms;
        let meta_bytes = canonical_json(&meta)?;
        atomic_write(
            self.host.fs,
            &self.home.cas_tmp(),
            &meta_path(body_path),
            &meta_bytes,
            FileMode::Private,
        )
        .map_err(|e| Error::from_io("registry.cache_meta_write", e))?;
        Ok(meta)
    }
}

fn meta_path(body_path: &Path) -> PathBuf {
    let mut name = body_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    name.push_str(".meta.json");
    body_path.with_file_name(name)
}

/// Lowercased host with `:` replaced by `_`, matching `[a-z0-9._-]+`.
pub fn sanitize_host(host: &str) -> String {
    host.to_ascii_lowercase().replace(':', "_")
}

/// Lowercase hex SHA-256.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}
